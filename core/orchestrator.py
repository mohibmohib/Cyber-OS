"""
core/orchestrator.py — Async execution engine for the CyberOS framework.

Responsibilities:
  - Load the correct auth module (http / https / ftp / ssh) based on config
  - Run all password attempts concurrently using asyncio + a semaphore
  - Respect thread limits, per-attempt delay, and stop-on-success flag
  - Track per-attempt latency and pass it to the logger
  - Report live progress and return a structured result dict to main.py
  - Handles both legacy bool returns AND new LoginResult objects
  - Detects CAPTCHA / rate-limit warnings and pauses automatically
  - Real-world fixes: retry logic, connection error handling, module fallback

Real-world environment improvements:
  - Per-attempt latency measurement (passed to logger)
  - Exponential back-off on rate-limit / 429 responses
  - Connection-refused detection stops wasting attempts
  - Configurable jitter to avoid anti-bot fingerprinting
  - Session metadata passed to logger for rich reports

Usage (called from main.py):
    from core.orchestrator import orchestrate

    config = {
        "module":          "http",
        "target":          "http://localhost/login",
        "username":        "admin",
        "threads":         10,
        "timeout":         10,
        "delay":           0.0,
        "stop_on_success": True,
        "jitter":          0.0,   # add random jitter (0–N seconds) between attempts
        "max_retries":     1,     # retry on transient errors
    }
    result = asyncio.run(orchestrate(config, wordlist))
"""

import asyncio
import importlib
import time
import random
from typing import Any

from core.logger import (
    get_logger,
    log_info,
    log_warn,
    log_error,
    log_attempt,
    log_progress,
    log_section,
    print_report_summary,
    _session_meta,
)


# ─────────────────────────────────────────────────────────────────────────────
#  MODULE REGISTRY
# ─────────────────────────────────────────────────────────────────────────────

SUPPORTED_MODULES = ("http", "https", "ftp", "ssh")

MODULE_FILE_MAP = {
    "http":  "modules.http_module",
    "https": "modules.http_module",
    "ftp":   "modules.ftp",
    "ssh":   "modules.ssh",
}


def _load_module(name: str):
    """Load and return the auth module for the given protocol name."""
    if name not in SUPPORTED_MODULES:
        raise ValueError(f"Unknown module '{name}'. Supported: {SUPPORTED_MODULES}")

    module_path = MODULE_FILE_MAP[name]

    # Try primary path
    try:
        mod = importlib.import_module(module_path)
        log_info(f"Loaded module: {module_path.replace('.', '/')}.py")
        return mod
    except ModuleNotFoundError:
        pass

    # Fallback: legacy names (modules.http, modules.https, etc.)
    for legacy_path in (f"modules.{name}", f"modules.http"):
        try:
            mod = importlib.import_module(legacy_path)
            log_info(f"Loaded module (fallback): {legacy_path.replace('.', '/')}.py")
            return mod
        except ModuleNotFoundError:
            continue

    raise ImportError(
        f"Could not load module for '{name}'.\n"
        f"  Tried: {module_path}\n"
        f"  Tried: modules.{name}\n"
        f"  Make sure modules/ directory exists and contains the right file."
    )


# ─────────────────────────────────────────────────────────────────────────────
#  RESULT NORMALISER
# ─────────────────────────────────────────────────────────────────────────────

def _normalise_result(raw) -> dict:
    """Convert whatever try_login() returns into a standard dict."""
    # New LoginResult object
    if hasattr(raw, "success") and hasattr(raw, "password"):
        return {
            "success":    raw.success,
            "password":   raw.password,
            "warning":    getattr(raw, "warning",   ""),
            "reason":     getattr(raw, "reason",    ""),
            "token":      getattr(raw, "token",     ""),
            "final_url":  getattr(raw, "final_url", ""),
            "status_code": getattr(raw, "status_code", 0),
        }

    # Legacy (bool, str) tuple
    if isinstance(raw, tuple) and len(raw) == 2:
        success, password = raw
        return {
            "success":    bool(success),
            "password":   str(password),
            "warning":    "",
            "reason":     "",
            "token":      "",
            "final_url":  "",
            "status_code": 0,
        }

    # Plain bool
    if isinstance(raw, bool):
        return {
            "success":    raw,
            "password":   "",
            "warning":    "",
            "reason":     "",
            "token":      "",
            "final_url":  "",
            "status_code": 0,
        }

    return {
        "success":    False,
        "password":   "",
        "warning":    "",
        "reason":     f"unexpected return type: {type(raw).__name__}",
        "token":      "",
        "final_url":  "",
        "status_code": 0,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  MODULE CALLER (sync, runs in thread executor)
# ─────────────────────────────────────────────────────────────────────────────

def _call_try_login(
    module,
    target:       str,
    username:     str,
    password:     str,
    timeout:      int,
    extra_kwargs: dict,
) -> dict:
    """
    Call module.try_login() with graceful argument fallback.

    Returns normalised result dict with added latency_ms field.
    """
    kwargs = dict(extra_kwargs)  # local copy — don't mutate shared dict
    port   = kwargs.pop("port", None)

    t0 = time.perf_counter()

    # Try with all kwargs first (most capable signature)
    try:
        if port:
            raw = module.try_login(target, username, password, timeout=timeout, port=port, **kwargs)
        else:
            raw = module.try_login(target, username, password, timeout=timeout, **kwargs)
        latency_ms = (time.perf_counter() - t0) * 1000
        result = _normalise_result(raw)
        result["latency_ms"] = round(latency_ms, 2)
        return result
    except TypeError:
        pass

    # Retry with only timeout
    try:
        raw = module.try_login(target, username, password, timeout=timeout)
        latency_ms = (time.perf_counter() - t0) * 1000
        result = _normalise_result(raw)
        result["latency_ms"] = round(latency_ms, 2)
        return result
    except TypeError:
        pass

    # Bare call
    try:
        raw = module.try_login(target, username, password)
        latency_ms = (time.perf_counter() - t0) * 1000
        result = _normalise_result(raw)
        result["latency_ms"] = round(latency_ms, 2)
        return result
    except Exception as exc:
        latency_ms = (time.perf_counter() - t0) * 1000
        return {
            "success": False, "password": password,
            "warning": "", "reason": f"call error: {exc}",
            "token": "", "final_url": "", "status_code": 0,
            "latency_ms": round(latency_ms, 2),
        }


# ─────────────────────────────────────────────────────────────────────────────
#  SINGLE ATTEMPT COROUTINE
# ─────────────────────────────────────────────────────────────────────────────

# Back-off schedule (seconds) for rate-limit events
_BACKOFF_SCHEDULE = [5, 10, 30, 60]

async def _attempt(
    module,
    target:        str,
    username:      str,
    password:      str,
    timeout:       int,
    delay:         float,
    jitter:        float,
    semaphore:     asyncio.Semaphore,
    stop_event:    asyncio.Event,
    pause_event:   asyncio.Event,
    pause_duration: list,   # mutable [seconds] so coroutines share the value
    counters:      dict,
    extra_kwargs:  dict,
    max_retries:   int = 1,
) -> dict[str, Any]:
    """
    Run one password attempt inside the semaphore, with latency tracking.
    """
    if stop_event.is_set():
        return {"password": password, "success": False,
                "error": "skipped", "warning": "", "token": "",
                "latency_ms": 0, "reason": "skipped"}

    async with semaphore:
        if stop_event.is_set():
            return {"password": password, "success": False,
                    "error": "skipped", "warning": "", "token": "",
                    "latency_ms": 0, "reason": "skipped"}

        # Honour active rate-limit pause
        if pause_event.is_set():
            wait_s = pause_duration[0] if pause_duration else 10
            log_warn(f"⏸  Rate-limit pause — waiting {wait_s}s before continuing...")
            await asyncio.sleep(wait_s)

        # Fixed delay between attempts
        if delay > 0:
            await asyncio.sleep(delay)

        # Optional random jitter (avoids bot fingerprinting in real environments)
        if jitter > 0:
            await asyncio.sleep(random.uniform(0, jitter))

        loop  = asyncio.get_event_loop()
        error = None
        result = None

        for attempt_no in range(max(1, max_retries)):
            try:
                result = await loop.run_in_executor(
                    None,
                    _call_try_login,
                    module, target, username, password, timeout, extra_kwargs,
                )
                error = None
                break  # success or expected failure — no retry needed

            except ConnectionRefusedError:
                error = "connection refused"
                result = {
                    "success": False, "password": password,
                    "warning": "CONNECTION REFUSED — is the target running?",
                    "reason": "connection refused", "token": "",
                    "final_url": "", "status_code": 0, "latency_ms": 0,
                }
                stop_event.set()  # fatal — abort all remaining attempts
                break

            except Exception as exc:
                error = str(exc)
                result = {
                    "success": False, "password": password,
                    "warning": "", "reason": error,
                    "token": "", "final_url": "", "status_code": 0, "latency_ms": 0,
                }
                if attempt_no < max_retries - 1:
                    await asyncio.sleep(1.0)  # brief pause before retry

        if result is None:
            result = {
                "success": False, "password": password,
                "warning": "", "reason": "no result", "token": "",
                "final_url": "", "status_code": 0, "latency_ms": 0,
            }

        success     = result.get("success", False)
        warning     = result.get("warning", "")
        token       = result.get("token",   "")
        reason      = result.get("reason",  "")
        latency_ms  = result.get("latency_ms", 0)
        status_code = result.get("status_code", 0)
        final_url   = result.get("final_url", "")

        # ── Handle warnings ──────────────────────────────────────────────────
        if warning:
            if any(k in warning for k in ("RATE LIMIT", "LOCKOUT", "rate limit", "lockout")):
                log_warn(f"⚠  {warning}")
                pause_event.set()
                back_idx = min(counters.get("backoff_count", 0), len(_BACKOFF_SCHEDULE) - 1)
                pause_duration[0] = _BACKOFF_SCHEDULE[back_idx]
                counters["backoff_count"] = counters.get("backoff_count", 0) + 1
                await asyncio.sleep(pause_duration[0])
                pause_event.clear()

            elif "CAPTCHA" in warning or "captcha" in warning:
                log_warn(f"⚠  {warning}")
                stop_event.set()  # CAPTCHA blocks all future attempts

            elif "CONNECTION REFUSED" in warning:
                log_warn(f"⚠  {warning}")
                stop_event.set()

        # ── Update counters ──────────────────────────────────────────────────
        counters["total"] += 1
        if success:
            counters["found"] += 1

        # ── Log the attempt with full context ─────────────────────────────────
        log_attempt(
            module      = module.__name__.split(".")[-1].replace("_module", "").upper(),
            username    = username,
            password    = password,
            success     = success,
            reason      = reason if reason and not error else (error or ""),
            latency_ms  = latency_ms,
            target      = target,
            status_code = status_code,
            final_url   = final_url,
            warning     = warning,
        )

        if success:
            stop_event.set()
            if token:
                log_info(f"Token captured: {token[:80]}{'...' if len(token) > 80 else ''}")

        return {
            "password":   password,
            "success":    success,
            "error":      error,
            "warning":    warning,
            "token":      token,
            "latency_ms": latency_ms,
            "reason":     reason,
        }


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────────────────

async def orchestrate(config: dict, wordlist: list[str]) -> dict[str, Any]:
    """
    Run the full auth-testing session asynchronously.

    Returns:
        {
            "success":   bool,
            "password":  str | None,
            "attempts":  int,
            "skipped":   int,
            "elapsed":   float,
            "token":     str,
        }
    """
    # ── Unpack config ────────────────────────────────────────────────────────
    module_name = config["module"]
    target      = config["target"]
    username    = config["username"]
    threads     = min(config.get("threads",         5), 50)
    timeout     = config.get("timeout",             10)
    delay       = config.get("delay",              0.0)
    jitter      = config.get("jitter",             0.0)
    stop_on_win = config.get("stop_on_success",   True)
    max_retries = config.get("max_retries",           1)

    # Advanced options forwarded to auth modules
    extra_kwargs: dict = {}
    for key in ("port", "proxy", "force_type", "custom_headers",
                "use_selenium", "json_fields", "domain", "verify_ssl"):
        if config.get(key):
            extra_kwargs[key] = config[key]

    # ── Banner ───────────────────────────────────────────────────────────────
    log_section("Starting session")
    log_info(f"Module      : {module_name.upper()}")
    log_info(f"Target      : {target}")
    log_info(f"Username    : {username}")
    log_info(f"Passwords   : {len(wordlist)}")
    log_info(f"Threads     : {threads}")
    log_info(f"Timeout     : {timeout}s")
    if delay:    log_info(f"Delay       : {delay}s per attempt")
    if jitter:   log_info(f"Jitter      : 0–{jitter}s random jitter")
    if max_retries > 1: log_info(f"Max retries : {max_retries}")
    if stop_on_win:     log_info("Stop-on-win : enabled")
    if extra_kwargs.get("proxy"):      log_info(f"Proxy       : {extra_kwargs['proxy']}")
    if extra_kwargs.get("force_type"): log_info(f"Force type  : {extra_kwargs['force_type']}")
    if extra_kwargs.get("use_selenium"): log_info("Selenium    : enabled")

    # ── Validate target reachability (real-world check) ──────────────────────
    _check_target_reachable(target, module_name, extra_kwargs.get("port"))

    # ── Load module ──────────────────────────────────────────────────────────
    try:
        module = _load_module(module_name)
    except (ValueError, ImportError) as exc:
        log_error(str(exc))
        return {
            "success": False, "password": None,
            "attempts": 0, "skipped": 0, "elapsed": 0.0, "token": "",
        }

    # ── Shared state ─────────────────────────────────────────────────────────
    semaphore      = asyncio.Semaphore(threads)
    stop_event     = asyncio.Event()
    pause_event    = asyncio.Event()
    pause_duration = [10]   # mutable — shared across all coroutines
    counters       = {"total": 0, "found": 0, "backoff_count": 0}

    log_section("Attempting passwords")
    start_time = time.perf_counter()

    # ── Build and run all tasks ──────────────────────────────────────────────
    tasks = [
        _attempt(
            module         = module,
            target         = target,
            username       = username,
            password       = pw,
            timeout        = timeout,
            delay          = delay,
            jitter         = jitter,
            semaphore      = semaphore,
            stop_event     = stop_event if stop_on_win else asyncio.Event(),
            pause_event    = pause_event,
            pause_duration = pause_duration,
            counters       = counters,
            extra_kwargs   = dict(extra_kwargs),  # fresh copy per task
            max_retries    = max_retries,
        )
        for pw in wordlist
    ]

    results = await asyncio.gather(*tasks, return_exceptions=True)
    elapsed = time.perf_counter() - start_time

    # ── Parse results ────────────────────────────────────────────────────────
    winning_password = None
    winning_token    = ""
    real_attempts    = 0
    skipped          = 0

    for r in results:
        if isinstance(r, Exception):
            log_error(f"Unhandled task exception: {r}")
            continue
        if r.get("error") == "skipped":
            skipped += 1
        else:
            real_attempts += 1
        if r.get("success"):
            winning_password = r["password"]
            winning_token    = r.get("token", "")

    # Final progress bar
    log_progress(real_attempts, real_attempts, found=winning_password is not None)

    # ── Summary ──────────────────────────────────────────────────────────────
    result = {
        "success":  winning_password is not None,
        "password": winning_password,
        "attempts": real_attempts,
        "skipped":  skipped,
        "elapsed":  round(elapsed, 2),
        "elapsed_s": round(elapsed, 2),
        "token":    winning_token,
    }

    log_section("Session complete")
    log_info(f"Attempts made : {real_attempts}")
    if skipped:   log_info(f"Skipped       : {skipped} (stop-on-success)")
    log_info(f"Elapsed       : {elapsed:.2f}s")
    log_info(
        f"Avg speed     : {real_attempts / elapsed:.1f} attempts/s"
        if elapsed > 0 else "Avg speed: —"
    )
    if counters.get("backoff_count", 0):
        log_warn(f"Rate-limit backoffs triggered: {counters['backoff_count']}")
    if winning_token:
        log_info(f"Token captured: {winning_token[:60]}")

    summary_data = {
        "module":    module_name,
        "target":    target,
        "username":  username,
        "attempts":  real_attempts,
        "skipped":   skipped,
        "elapsed_s": round(elapsed, 2),
        **result,
    }
    print_report_summary(summary_data)

    return result


# ─────────────────────────────────────────────────────────────────────────────
#  REAL-WORLD TARGET REACHABILITY CHECK
# ─────────────────────────────────────────────────────────────────────────────

def _check_target_reachable(target: str, module: str, port=None) -> None:
    """
    Quick connectivity check before starting.
    Logs a warning (does NOT abort) if the target seems unreachable.
    """
    import socket
    from urllib.parse import urlparse

    try:
        parsed = urlparse(target)
        host   = parsed.hostname or target

        default_ports = {"ssh": 22, "ftp": 21, "http": 80, "https": 443}
        check_port    = port or parsed.port or default_ports.get(module.lower(), 80)

        sock = socket.create_connection((host, int(check_port)), timeout=3)
        sock.close()
        log_info(f"Target reachable : {host}:{check_port}")
    except ConnectionRefusedError:
        log_warn(f"Target port appears CLOSED — {target} (port {check_port})")
        log_warn("Proceeding anyway — verify target is running before continuing.")
    except socket.timeout:
        log_warn(f"Target did not respond within 3s — {target}")
        log_warn("Proceeding anyway — target may be slow or filtered.")
    except Exception as exc:
        log_warn(f"Reachability check failed: {exc}")


# ─────────────────────────────────────────────────────────────────────────────
#  SELF-TEST
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import types
    import json as _json

    fake_http = types.ModuleType("modules.http_module")

    class FakeResult:
        def __init__(self, success, password):
            self.success    = success
            self.password   = password
            self.warning    = ""
            self.reason     = "test"
            self.token      = "fake.jwt.token" if success else ""
            self.final_url  = "http://localhost/dashboard" if success else ""
            self.status_code = 200 if success else 401

    def _fake_try_login(target, username, password, timeout=10, **kwargs):
        import time as _t
        _t.sleep(0.02)
        return FakeResult(password == "hunter2", password)

    fake_http.try_login = _fake_try_login
    sys.modules["modules"]             = types.ModuleType("modules")
    sys.modules["modules.http_module"] = fake_http

    from core.logger import setup_logger
    setup_logger(
        log_dir="logs",
        meta={"module": "http", "target": "http://localhost/login", "username": "admin"},
    )

    wordlist = [
        "password", "123456", "admin", "letmein",
        "qwerty", "abc123", "welcome", "hunter2",
        "monkey", "dragon",
    ]

    config = {
        "module":          "http",
        "target":          "http://localhost/login",
        "username":        "admin",
        "threads":         4,
        "timeout":         5,
        "delay":           0.0,
        "stop_on_success": True,
        "jitter":          0.0,
        "max_retries":     1,
    }

    result = asyncio.run(orchestrate(config, wordlist))
    print("\nReturn value:")
    print(_json.dumps({k: v for k, v in result.items()}, indent=2))
