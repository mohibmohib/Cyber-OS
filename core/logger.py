"""
core/logger.py — Detailed logging system for the CyberOS cybersecurity framework.

Provides:
  - Colored console output (no external dependencies)
  - Structured file-based session logging with full context
  - Per-attempt log entries: timestamp, module, target, username, password, result, reason, latency
  - JSON-Lines (.jsonl) machine-readable log alongside human-readable .log
  - Rich JSON report generation with statistics, timeline, and recommendations
  - HTML report generation (self-contained, no external deps)
  - Global logger shared across all modules

Usage:
    from core.logger import setup_logger, log_attempt, save_report, get_logger

    setup_logger()
    log_attempt("http", "admin", "1234", False, reason="Invalid credentials", latency_ms=42)
    log_attempt("ssh",  "root",  "toor",  True,  reason="password auth succeeded", latency_ms=18)
    save_report({ "target": "...", "attempts": 50, ... })
"""

import logging
import json
import os
import sys
import time
import socket
import platform
from datetime import datetime, timezone
from typing import Optional, Any


# ─────────────────────────────────────────────
# ANSI color codes (no third-party libs needed)
# ─────────────────────────────────────────────

class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"

    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

    BG_RED    = "\033[41m"
    BG_GREEN  = "\033[42m"
    BG_YELLOW = "\033[43m"


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if sys.platform == "win32":
        return os.environ.get("ANSICON") is not None or "WT_SESSION" in os.environ
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


USE_COLOR = _supports_color()


def colorize(text: str, *codes: str) -> str:
    if not USE_COLOR:
        return text
    return "".join(codes) + text + Color.RESET


# ─────────────────────────────────────────────
# Prefix helpers
# ─────────────────────────────────────────────

def _prefix_info()    -> str: return colorize("[*]", Color.CYAN,    Color.BOLD)
def _prefix_success() -> str: return colorize("[+]", Color.GREEN,   Color.BOLD)
def _prefix_fail()    -> str: return colorize("[-]", Color.GRAY)
def _prefix_warn()    -> str: return colorize("[!]", Color.YELLOW,  Color.BOLD)
def _prefix_error()   -> str: return colorize("[✗]", Color.RED,     Color.BOLD)
def _prefix_ai()      -> str: return colorize("[AI]", Color.MAGENTA, Color.BOLD)

MODULE_COLORS = {
    "http":  Color.BLUE,
    "https": Color.CYAN,
    "ftp":   Color.YELLOW,
    "ssh":   Color.MAGENTA,
}

def _module_tag(module: str) -> str:
    color = MODULE_COLORS.get(module.lower(), Color.WHITE)
    return colorize(f"[{module.upper():^5}]", color, Color.BOLD)


# ─────────────────────────────────────────────
# Global state
# ─────────────────────────────────────────────

_logger:        Optional[logging.Logger] = None
_jsonl_path:    Optional[str]            = None   # machine-readable JSONL log
_session_start: Optional[float]          = None
_session_meta:  dict                     = {}      # filled by setup_logger()

# In-memory attempt history for report generation
_attempt_history: list[dict] = []
_warning_history: list[dict] = []


# ─────────────────────────────────────────────
# Setup
# ─────────────────────────────────────────────

def setup_logger(
    log_dir:  str  = "logs",
    filename: str  = "",
    level:    int  = logging.DEBUG,   # DEBUG so FAIL lines go to file too
    disabled: bool = False,
    meta:     dict = None,            # extra session metadata (target, module, etc.)
) -> logging.Logger:
    """
    Initialise the global logger.

    Creates two files in log_dir:
      session_<ts>.log    — Human-readable, full detail
      session_<ts>.jsonl  — JSON-Lines, one record per attempt (machine-readable)
    """
    global _logger, _jsonl_path, _session_start, _session_meta, _attempt_history, _warning_history

    _session_start    = time.time()
    _session_meta     = meta or {}
    _attempt_history  = []
    _warning_history  = []

    logger = logging.getLogger("cyber_os")
    logger.setLevel(level)
    logger.handlers.clear()
    logger.propagate = False

    if not disabled:
        os.makedirs(log_dir, exist_ok=True)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file  = filename or os.path.join(log_dir, f"session_{ts}.log")
        jsonl_file = log_file.replace(".log", ".jsonl")
        _jsonl_path = jsonl_file

        # ── Human-readable handler ──────────────────────────────────────────
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(level)
        fh.setFormatter(_DetailedFormatter())
        logger.addHandler(fh)

        # ── Write session header to .log ────────────────────────────────────
        _write_session_header(log_file, meta or {})

        # ── Initialise .jsonl with session header record ────────────────────
        _append_jsonl(jsonl_file, {
            "record_type": "session_start",
            "timestamp":   _iso_now(),
            "session_id":  ts,
            "host":        _safe_hostname(),
            "platform":    platform.platform(),
            "python":      platform.python_version(),
            "framework":   "CyberOS v1.0.0",
            **(_session_meta),
        })

        print(f"{_prefix_info()} Log  : {colorize(log_file,  Color.DIM)}")
        print(f"{_prefix_info()} JSONL: {colorize(jsonl_file, Color.DIM)}")

    else:
        _jsonl_path = None

    _logger = logger
    return logger


def get_logger() -> logging.Logger:
    global _logger
    if _logger is None:
        setup_logger()
    return _logger


# ─────────────────────────────────────────────
# Custom log formatter
# ─────────────────────────────────────────────

class _DetailedFormatter(logging.Formatter):
    """
    Formats each log record with:
      TIMESTAMP  LEVEL     [MODULE]  USERNAME:PASSWORD  →  RESULT  (reason)  latency_ms ms
    """
    def format(self, record: logging.LogRecord) -> str:
        ts    = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S.%f"
        )[:-3] + "Z"
        level = f"{record.levelname:<8}"
        return f"{ts}  {level}  {record.getMessage()}"


# ─────────────────────────────────────────────
# Session header writers
# ─────────────────────────────────────────────

def _safe_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "unknown"


def _iso_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _write_session_header(log_file: str, meta: dict) -> None:
    """Write a detailed banner to the top of the .log file."""
    divider  = "=" * 80
    ts       = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    hostname = _safe_hostname()
    plat     = platform.platform()
    pyver    = platform.python_version()

    lines = [
        divider,
        "  CyberOS — Modular Authentication Testing Framework",
        "  Session Log — For authorized lab use only",
        divider,
        f"  Session started : {ts}",
        f"  Host            : {hostname}",
        f"  Platform        : {plat}",
        f"  Python          : {pyver}",
    ]

    if meta:
        lines.append(f"  {'-' * 76}")
        for k, v in meta.items():
            lines.append(f"  {k:<20}: {v}")

    lines += [
        divider,
        "",
        f"  {'TIMESTAMP (UTC)':<28}  {'LEVEL':<8}  DETAIL",
        f"  {'-' * 76}",
        "",
    ]

    header_text = "\n".join(lines) + "\n"

    with open(log_file, "w", encoding="utf-8") as f:
        f.write(header_text)


# ─────────────────────────────────────────────
# JSONL helper
# ─────────────────────────────────────────────

def _append_jsonl(path: str, record: dict) -> None:
    """Append a single JSON record (one line) to the .jsonl file."""
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")
    except Exception:
        pass  # never crash the main flow because of logging


# ─────────────────────────────────────────────
# Core logging functions
# ─────────────────────────────────────────────

def log_attempt(
    module:      str,
    username:    str,
    password:    str,
    success:     bool,
    extra:       str   = "",
    reason:      str   = "",
    latency_ms:  float = 0.0,
    target:      str   = "",
    status_code: int   = 0,
    final_url:   str   = "",
    warning:     str   = "",
) -> None:
    """
    Log a single authentication attempt.

    Writes to:
      - Console     (colored, human-readable)
      - .log file   (timestamped, full detail)
      - .jsonl file (structured record for machine parsing)
      - In-memory   (_attempt_history for report generation)
    """
    logger     = get_logger()
    tag        = _module_tag(module)
    elapsed_s  = round(time.time() - (_session_start or time.time()), 3)
    ts         = _iso_now()

    # ── Build detail string ──────────────────────────────────────────────────
    reason_str = reason or extra or ""
    lat_str    = f"  [{latency_ms:.0f}ms]" if latency_ms > 0 else ""
    warn_str   = f"  ⚠ {warning}" if warning else ""

    if success:
        creds   = colorize(f"{username}:{password}", Color.GREEN, Color.BOLD)
        status  = colorize("SUCCESS ✓", Color.GREEN, Color.BOLD)
        prefix  = _prefix_success()

        log_msg = (
            f"[{module.upper():>5}]  {username}:{password}"
            f"  →  SUCCESS"
            f"  reason={reason_str!r}"
            f"  latency={latency_ms:.0f}ms"
            f"  elapsed={elapsed_s}s"
            + (f"  target={target}" if target else "")
            + (f"  status={status_code}" if status_code else "")
            + (f"  final_url={final_url}" if final_url else "")
            + (f"  warning={warning!r}" if warning else "")
        )
        logger.info(log_msg)
    else:
        creds   = colorize(f"{username}:{password}", Color.DIM)
        status  = colorize("FAIL ✗", Color.GRAY)
        prefix  = _prefix_fail()

        log_msg = (
            f"[{module.upper():>5}]  {username}:{password}"
            f"  →  FAIL"
            f"  reason={reason_str!r}"
            f"  latency={latency_ms:.0f}ms"
            f"  elapsed={elapsed_s}s"
            + (f"  target={target}" if target else "")
            + (f"  status={status_code}" if status_code else "")
            + (f"  warning={warning!r}" if warning else "")
        )
        logger.debug(log_msg)

    # Console output
    reason_disp = f"  {colorize(f'({reason_str[:60]})', Color.DIM)}" if reason_str else ""
    lat_disp    = colorize(lat_str, Color.GRAY) if lat_str else ""
    warn_disp   = colorize(warn_str, Color.YELLOW) if warn_str else ""
    print(f"  {tag} {creds} → {status}{reason_disp}{lat_disp}{warn_disp}")

    # ── JSONL record ─────────────────────────────────────────────────────────
    record: dict[str, Any] = {
        "record_type": "attempt",
        "timestamp":   ts,
        "elapsed_s":   elapsed_s,
        "module":      module.lower(),
        "target":      target,
        "username":    username,
        "password":    password,
        "success":     success,
        "reason":      reason_str,
        "latency_ms":  round(latency_ms, 2),
        "status_code": status_code,
        "final_url":   final_url,
        "warning":     warning,
    }
    if _jsonl_path:
        _append_jsonl(_jsonl_path, record)

    # ── In-memory history ────────────────────────────────────────────────────
    _attempt_history.append(record)
    if warning:
        _warning_history.append({"timestamp": ts, "warning": warning, "context": log_msg})


# ──────────────────────────────────────────────────────────────────
# Standard console helpers
# ──────────────────────────────────────────────────────────────────

def log_info(message: str) -> None:
    get_logger().info(message)
    print(f"{_prefix_info()} {message}")

def log_warn(message: str) -> None:
    get_logger().warning(message)
    print(f"{_prefix_warn()} {colorize(message, Color.YELLOW)}")

def log_error(message: str) -> None:
    get_logger().error(message)
    print(f"{_prefix_error()} {colorize(message, Color.RED)}")

def log_success(message: str) -> None:
    get_logger().info(f"SUCCESS: {message}")
    print(f"{_prefix_success()} {colorize(message, Color.GREEN, Color.BOLD)}")

def log_ai(message: str) -> None:
    get_logger().info(f"[AI] {message}")
    print(f"{_prefix_ai()} {colorize(message, Color.MAGENTA)}")

def log_section(title: str) -> None:
    width = 60
    bar   = colorize("─" * width, Color.DIM)
    label = colorize(f" {title} ", Color.CYAN, Color.BOLD)
    print(f"\n{bar}\n  {label}\n{bar}\n")
    get_logger().info(f"\n{'='*60}\n  {title}\n{'='*60}")


# ─────────────────────────────────────────────
# Progress display
# ─────────────────────────────────────────────

def log_progress(current: int, total: int, found: bool = False) -> None:
    pct    = (current / total * 100) if total else 0
    bar_w  = 30
    filled = int(bar_w * current / total) if total else 0
    bar    = colorize("█" * filled, Color.CYAN) + colorize("░" * (bar_w - filled), Color.DIM)
    status = colorize("FOUND ✓", Color.GREEN, Color.BOLD) if found else f"{pct:5.1f}%"
    rate   = ""
    if _session_start and current > 0:
        elapsed = time.time() - _session_start
        if elapsed > 0:
            rate = colorize(f"  {current/elapsed:.1f}/s", Color.GRAY)
    line = f"\r  {bar}  {colorize(str(current), Color.WHITE)}/{total}  {status}{rate}  "
    sys.stdout.write(line)
    sys.stdout.flush()
    if current >= total or found:
        sys.stdout.write("\n")
        sys.stdout.flush()


# ─────────────────────────────────────────────
# Report generation
# ─────────────────────────────────────────────

def _compute_statistics(attempts: list[dict]) -> dict:
    """Compute rich statistics from attempt history."""
    total       = len(attempts)
    successes   = [a for a in attempts if a.get("success")]
    failures    = [a for a in attempts if not a.get("success")]
    warnings    = [a for a in attempts if a.get("warning")]
    latencies   = [a["latency_ms"] for a in attempts if a.get("latency_ms", 0) > 0]

    # Password length distribution
    lengths: dict[int, int] = {}
    for a in attempts:
        l = len(a.get("password", ""))
        lengths[l] = lengths.get(l, 0) + 1

    # Failure reason distribution
    reasons: dict[str, int] = {}
    for a in failures:
        r = (a.get("reason") or "unknown")[:60]
        reasons[r] = reasons.get(r, 0) + 1

    # Top attempted passwords (most common)
    pw_counts: dict[str, int] = {}
    for a in attempts:
        pw = a.get("password", "")
        pw_counts[pw] = pw_counts.get(pw, 0) + 1
    top_passwords = sorted(pw_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    # Timeline — first / last attempt timestamps
    timestamps = [a["timestamp"] for a in attempts if a.get("timestamp")]

    return {
        "total_attempts":         total,
        "successful_attempts":    len(successes),
        "failed_attempts":        len(failures),
        "warning_count":          len(warnings),
        "success_rate_pct":       round(len(successes) / total * 100, 2) if total else 0,
        "avg_latency_ms":         round(sum(latencies) / len(latencies), 2) if latencies else 0,
        "min_latency_ms":         round(min(latencies), 2) if latencies else 0,
        "max_latency_ms":         round(max(latencies), 2) if latencies else 0,
        "password_length_dist":   dict(sorted(lengths.items())),
        "failure_reason_dist":    dict(sorted(reasons.items(), key=lambda x: x[1], reverse=True)),
        "top_attempted_passwords": [{"password": p, "count": c} for p, c in top_passwords],
        "first_attempt_ts":       timestamps[0] if timestamps else "",
        "last_attempt_ts":        timestamps[-1] if timestamps else "",
    }


def _compute_recommendations(data: dict, stats: dict) -> list[str]:
    """Generate security recommendations from session results."""
    recs = []

    if data.get("success"):
        pw = data.get("password", "")
        if pw:
            if len(pw) < 8:
                recs.append(f"CRITICAL: Compromised password '{pw}' is only {len(pw)} chars — change immediately and enforce minimum 12-char policy.")
            else:
                recs.append(f"Password '{pw}' was found in a wordlist — replace with a random 16+ char password.")
        recs.append("Enable multi-factor authentication (MFA/2FA) on this service.")
        recs.append("Review access logs for this account for unauthorized activity.")
        recs.append("Rotate all credentials on this system.")

    if stats.get("avg_latency_ms", 0) < 50:
        recs.append("No rate limiting detected — the server responds too quickly to brute-force attempts. Implement login throttling (e.g., max 5 attempts / minute per IP).")

    if stats.get("warning_count", 0) == 0 and stats.get("total_attempts", 0) > 20:
        recs.append("No lockout or CAPTCHA triggered after many attempts — implement account lockout policy (e.g., 10 failed attempts → 15-minute lockout).")

    module = data.get("module", "").lower()
    if module == "ftp":
        recs.append("FTP transmits credentials in plaintext — migrate to SFTP (SSH File Transfer Protocol) or FTPS.")
    if module == "http":
        target = data.get("target", "")
        if target.startswith("http://"):
            recs.append("Login form uses plain HTTP — credentials are sent unencrypted. Enforce HTTPS with HSTS.")

    recs.append("Use a password manager and unique credentials for every service.")
    recs.append("Consider deploying fail2ban or equivalent IPS to block repeated login failures.")

    return recs


def save_report(data: dict, output_path: Optional[str] = None) -> str:
    """
    Save a detailed session report as a JSON file.

    The report includes:
      - Session metadata (framework, host, timestamps)
      - Target and module info
      - Full result (success/fail, password, token)
      - Attempt statistics (counts, latencies, distributions)
      - All warnings encountered
      - Attempt history (first 500 entries)
      - Security recommendations

    Returns the path where the report was saved.
    """
    if not output_path:
        os.makedirs("reports", exist_ok=True)
        ts          = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = os.path.join("reports", f"report_{ts}.json")

    elapsed_total = round(time.time() - (_session_start or time.time()), 2)

    # Determine attempts to include — prefer live history, fallback to data count
    attempts_to_use = _attempt_history[:]

    stats = _compute_statistics(attempts_to_use)
    recs  = _compute_recommendations(data, stats)

    # Enrich stats with session elapsed if not set
    if not stats.get("elapsed_s"):
        stats["elapsed_s"] = elapsed_total
    if elapsed_total > 0 and stats.get("total_attempts", 0) > 0:
        stats["attempts_per_second"] = round(stats["total_attempts"] / elapsed_total, 2)

    report = {
        # ── Header ───────────────────────────────────────────────────────────
        "framework":        "CyberOS — Modular Auth Testing Framework v1.0.0",
        "report_generated": _iso_now(),
        "session_host":     _safe_hostname(),
        "session_platform": platform.platform(),
        "warning":          "FOR AUTHORIZED LAB USE ONLY — Do not use against real systems without written permission.",

        # ── Session identity ──────────────────────────────────────────────────
        "session_start":  _attempt_history[0]["timestamp"] if _attempt_history else data.get("timestamp", _iso_now()),
        "session_end":    _iso_now(),
        "elapsed_s":      elapsed_total,

        # ── Target info ───────────────────────────────────────────────────────
        "module":    data.get("module",    "—"),
        "target":    data.get("target",    "—"),
        "port":      data.get("port",      0),
        "usernames": data.get("usernames", [data.get("username", "—")]),

        # ── Result ────────────────────────────────────────────────────────────
        "result": {
            "success":           data.get("success",  False),
            "found_username":    data.get("username",  None),
            "found_password":    data.get("password",  None),
            "session_token":     data.get("token",     ""),
            "total_attempts":    data.get("attempts",  0),
            "skipped_attempts":  data.get("skipped",   0),
            "elapsed_s":         elapsed_total,
        },

        # ── Statistics ────────────────────────────────────────────────────────
        "statistics": stats,

        # ── Warnings ─────────────────────────────────────────────────────────
        "warnings_encountered": _warning_history[:],

        # ── Attempt log (capped at 500 for file size) ─────────────────────────
        "attempt_log": _attempt_history[:500],
        "attempt_log_truncated": len(_attempt_history) > 500,
        "attempt_log_total":     len(_attempt_history),

        # ── Recommendations ───────────────────────────────────────────────────
        "security_recommendations": recs,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    # Also write HTML report alongside JSON
    html_path = output_path.replace(".json", ".html")
    _write_html_report(report, html_path)

    log_info(f"JSON report : {colorize(output_path, Color.CYAN)}")
    log_info(f"HTML report : {colorize(html_path,   Color.CYAN)}")

    return output_path


# ─────────────────────────────────────────────
# HTML Report
# ─────────────────────────────────────────────

def _write_html_report(report: dict, path: str) -> None:
    """Generate a self-contained HTML report (no external dependencies)."""
    result   = report.get("result", {})
    stats    = report.get("statistics", {})
    recs     = report.get("security_recommendations", [])
    warnings = report.get("warnings_encountered", [])
    attempts = report.get("attempt_log", [])

    success       = result.get("success", False)
    found_pw      = result.get("found_password", "")
    found_user    = result.get("found_username", "")
    status_color  = "#27ae60" if success else "#e74c3c"
    status_text   = "SUCCESS — Credentials Found" if success else "NOT FOUND — No Valid Credentials"
    status_icon   = "✓" if success else "✗"

    # Attempt table rows (last 200)
    attempt_rows = ""
    for a in attempts[-200:]:
        row_class = "success-row" if a.get("success") else ("warn-row" if a.get("warning") else "")
        pw_disp   = a.get("password", "")[:40]
        lat       = f"{a.get('latency_ms', 0):.0f}ms" if a.get("latency_ms") else "—"
        reason    = (a.get("reason") or "")[:60]
        warn_cell = f'<span class="badge warn">{a["warning"][:40]}</span>' if a.get("warning") else ""
        attempt_rows += f"""
        <tr class="{row_class}">
          <td>{a.get("timestamp","")[:19].replace("T"," ")}</td>
          <td><code>{a.get("module","").upper()}</code></td>
          <td>{a.get("username","")}</td>
          <td><code>{pw_disp}</code></td>
          <td class="{'success-cell' if a.get('success') else 'fail-cell'}">
            {'SUCCESS ✓' if a.get('success') else 'FAIL ✗'}
          </td>
          <td>{reason}</td>
          <td>{lat}</td>
          <td>{warn_cell}</td>
        </tr>"""

    # Recommendations
    rec_items = "".join(f"<li>{r}</li>" for r in recs)

    # Failure reason distribution
    reason_rows = ""
    for reason, count in list(stats.get("failure_reason_dist", {}).items())[:15]:
        reason_rows += f"<tr><td>{reason}</td><td>{count}</td></tr>"

    # Length distribution
    len_rows = ""
    for length, count in stats.get("password_length_dist", {}).items():
        len_rows += f"<tr><td>{length} chars</td><td>{count}</td></tr>"

    # Warning rows
    warn_rows = ""
    for w in warnings[:20]:
        warn_rows += f"<tr><td>{w.get('timestamp','')[:19].replace('T',' ')}</td><td>{w.get('warning','')}</td></tr>"
    if not warn_rows:
        warn_rows = "<tr><td colspan='2' style='color:#888'>No warnings recorded</td></tr>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>CyberOS Session Report</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0d1117; color: #c9d1d9; font-size: 14px; }}
    .header {{ background: linear-gradient(135deg, #161b22 0%, #0d1117 100%); border-bottom: 2px solid #30363d; padding: 24px 32px; }}
    .header h1 {{ font-size: 22px; color: #58a6ff; letter-spacing: 2px; text-transform: uppercase; }}
    .header p  {{ color: #8b949e; font-size: 12px; margin-top: 6px; }}
    .container {{ max-width: 1400px; margin: 0 auto; padding: 24px 32px; }}
    .status-banner {{ padding: 20px 28px; border-radius: 8px; margin-bottom: 24px;
                      background: {status_color}22; border: 2px solid {status_color};
                      display: flex; align-items: center; gap: 16px; }}
    .status-banner .icon {{ font-size: 36px; color: {status_color}; }}
    .status-banner .text h2 {{ font-size: 20px; color: {status_color}; }}
    .status-banner .text p  {{ color: #8b949e; font-size: 13px; margin-top: 4px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
    .card .label {{ font-size: 11px; color: #8b949e; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px; }}
    .card .value {{ font-size: 22px; font-weight: bold; color: #58a6ff; }}
    .card .value.green {{ color: #3fb950; }}
    .card .value.red   {{ color: #f85149; }}
    .card .value.yellow{{ color: #d29922; }}
    .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 24px; }}
    .section h3 {{ font-size: 15px; color: #58a6ff; margin-bottom: 16px; padding-bottom: 8px;
                   border-bottom: 1px solid #30363d; display: flex; align-items: center; gap: 8px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th {{ background: #1f2937; color: #8b949e; font-weight: 600; text-transform: uppercase;
          font-size: 11px; letter-spacing: 0.5px; padding: 10px 12px; text-align: left;
          border-bottom: 1px solid #30363d; }}
    td {{ padding: 8px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }}
    tr:hover td {{ background: #1c2128; }}
    .success-row td {{ background: #0d2318 !important; }}
    .warn-row td     {{ background: #271d09 !important; }}
    .success-cell {{ color: #3fb950; font-weight: bold; }}
    .fail-cell    {{ color: #6e7681; }}
    code {{ background: #1f2937; padding: 2px 6px; border-radius: 4px; font-family: monospace; font-size: 12px; color: #79c0ff; }}
    .badge {{ padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: bold; }}
    .badge.warn {{ background: #d29922; color: #000; }}
    .badge.success {{ background: #3fb950; color: #000; }}
    ul.recs {{ list-style: none; }}
    ul.recs li {{ padding: 8px 12px 8px 32px; border-left: 3px solid #d29922; margin-bottom: 8px;
                  background: #1a1600; border-radius: 0 4px 4px 0; position: relative; }}
    ul.recs li::before {{ content: "→"; position: absolute; left: 10px; color: #d29922; }}
    .meta-grid {{ display: grid; grid-template-columns: 200px 1fr; gap: 8px 16px; }}
    .meta-label {{ color: #8b949e; font-size: 13px; }}
    .meta-value {{ color: #c9d1d9; font-size: 13px; font-family: monospace; }}
    .found-box {{ background: #0d2318; border: 2px solid #3fb950; border-radius: 8px;
                  padding: 16px 20px; margin-bottom: 24px; }}
    .found-box h3 {{ color: #3fb950; margin-bottom: 12px; }}
    .found-box .cred {{ font-family: monospace; font-size: 16px; color: #fff; background: #1a3a24;
                        padding: 10px 16px; border-radius: 4px; display: inline-block; margin: 4px; }}
    .footer {{ text-align: center; padding: 24px; color: #484f58; font-size: 12px; border-top: 1px solid #21262d; margin-top: 32px; }}
    .tab-bar {{ display: flex; gap: 4px; margin-bottom: 16px; flex-wrap: wrap; }}
    .tab {{ padding: 6px 16px; border-radius: 20px; cursor: pointer; font-size: 13px;
             background: #21262d; color: #8b949e; border: 1px solid #30363d; transition: all 0.2s; }}
    .tab.active, .tab:hover {{ background: #58a6ff; color: #000; border-color: #58a6ff; }}
    .tab-content {{ display: none; }}
    .tab-content.active {{ display: block; }}
    .overflow-scroll {{ overflow-x: auto; }}
  </style>
</head>
<body>
<div class="header">
  <h1>⚡ CyberOS — Session Report</h1>
  <p>Generated: {report.get("report_generated","")[:19].replace("T"," ")} UTC
     &nbsp;|&nbsp; Host: {report.get("session_host","")}
     &nbsp;|&nbsp; Platform: {report.get("session_platform","").split("-")[0]}
     &nbsp;|&nbsp; FOR AUTHORIZED LAB USE ONLY</p>
</div>
<div class="container">

  <!-- Status Banner -->
  <div class="status-banner">
    <div class="icon">{status_icon}</div>
    <div class="text">
      <h2>{status_text}</h2>
      <p>Module: {report.get("module","").upper()}
         &nbsp;·&nbsp; Target: {report.get("target","")}
         &nbsp;·&nbsp; Elapsed: {report.get("elapsed_s",0):.2f}s
         &nbsp;·&nbsp; Attempts: {stats.get("total_attempts",0)}
      </p>
    </div>
  </div>

  {"<!-- Found Credentials -->" if success else ""}
  {f"""<div class="found-box">
    <h3>🔑 Credentials Found</h3>
    <span class="cred">Username: {found_user}</span>
    <span class="cred">Password: {found_pw}</span>
    {f'<span class="cred">Token: {result.get("session_token","")[:60]}…</span>' if result.get("session_token") else ""}
  </div>""" if success else ""}

  <!-- KPI Cards -->
  <div class="grid">
    <div class="card"><div class="label">Total Attempts</div><div class="value">{stats.get("total_attempts",0)}</div></div>
    <div class="card"><div class="label">Successes</div><div class="value {'green' if success else 'red'}">{stats.get("successful_attempts",0)}</div></div>
    <div class="card"><div class="label">Failures</div><div class="value">{stats.get("failed_attempts",0)}</div></div>
    <div class="card"><div class="label">Warnings</div><div class="value yellow">{stats.get("warning_count",0)}</div></div>
    <div class="card"><div class="label">Avg Latency</div><div class="value">{stats.get("avg_latency_ms",0):.0f}ms</div></div>
    <div class="card"><div class="label">Min Latency</div><div class="value">{stats.get("min_latency_ms",0):.0f}ms</div></div>
    <div class="card"><div class="label">Max Latency</div><div class="value">{stats.get("max_latency_ms",0):.0f}ms</div></div>
    <div class="card"><div class="label">Elapsed</div><div class="value">{report.get("elapsed_s",0):.1f}s</div></div>
    <div class="card"><div class="label">Speed</div><div class="value">{stats.get("attempts_per_second",0):.1f}/s</div></div>
    <div class="card"><div class="label">Success Rate</div><div class="value">{stats.get("success_rate_pct",0):.2f}%</div></div>
    <div class="card"><div class="label">Skipped</div><div class="value">{result.get("skipped_attempts",0)}</div></div>
  </div>

  <!-- Session Metadata -->
  <div class="section">
    <h3>📋 Session Details</h3>
    <div class="meta-grid">
      <span class="meta-label">Module</span>        <span class="meta-value">{report.get("module","").upper()}</span>
      <span class="meta-label">Target</span>         <span class="meta-value">{report.get("target","")}</span>
      <span class="meta-label">Port</span>           <span class="meta-value">{report.get("port","")}</span>
      <span class="meta-label">Usernames tested</span><span class="meta-value">{", ".join(str(u) for u in report.get("usernames",[]))}</span>
      <span class="meta-label">Session start</span>  <span class="meta-value">{report.get("session_start","")[:19].replace("T"," ")} UTC</span>
      <span class="meta-label">Session end</span>    <span class="meta-value">{report.get("session_end","")[:19].replace("T"," ")} UTC</span>
      <span class="meta-label">Total elapsed</span>  <span class="meta-value">{report.get("elapsed_s",0):.2f} seconds</span>
      <span class="meta-label">Attempt log file</span><span class="meta-value">See .jsonl alongside this report</span>
    </div>
  </div>

  <!-- Tabbed sections -->
  <div class="section">
    <h3>📊 Analysis</h3>
    <div class="tab-bar">
      <div class="tab active" onclick="showTab('tab-attempts')">Attempt Log</div>
      <div class="tab" onclick="showTab('tab-reasons')">Failure Reasons</div>
      <div class="tab" onclick="showTab('tab-lengths')">Password Lengths</div>
      <div class="tab" onclick="showTab('tab-warnings')">Warnings</div>
    </div>

    <div id="tab-attempts" class="tab-content active overflow-scroll">
      <p style="color:#8b949e;font-size:12px;margin-bottom:12px">
        Showing last {min(len(attempts),200)} of {len(attempts)} attempts
        {" — log truncated at 500" if report.get("attempt_log_truncated") else ""}
      </p>
      <table>
        <thead><tr>
          <th>Timestamp</th><th>Module</th><th>Username</th><th>Password</th>
          <th>Result</th><th>Reason</th><th>Latency</th><th>Warning</th>
        </tr></thead>
        <tbody>{attempt_rows if attempt_rows else "<tr><td colspan='8' style='color:#888'>No attempts recorded</td></tr>"}</tbody>
      </table>
    </div>

    <div id="tab-reasons" class="tab-content overflow-scroll">
      <table>
        <thead><tr><th>Failure Reason</th><th>Count</th></tr></thead>
        <tbody>{reason_rows if reason_rows else "<tr><td colspan='2' style='color:#888'>No failures recorded</td></tr>"}</tbody>
      </table>
    </div>

    <div id="tab-lengths" class="tab-content overflow-scroll">
      <table>
        <thead><tr><th>Password Length</th><th>Attempts</th></tr></thead>
        <tbody>{len_rows if len_rows else "<tr><td colspan='2' style='color:#888'>No data</td></tr>"}</tbody>
      </table>
    </div>

    <div id="tab-warnings" class="tab-content overflow-scroll">
      <table>
        <thead><tr><th>Timestamp</th><th>Warning</th></tr></thead>
        <tbody>{warn_rows}</tbody>
      </table>
    </div>
  </div>

  <!-- Recommendations -->
  <div class="section">
    <h3>🛡 Security Recommendations</h3>
    <ul class="recs">{''.join(f"<li>{r}</li>" for r in recs)}</ul>
  </div>

</div>
<div class="footer">
  CyberOS — For authorized lab use only — {report.get("report_generated","")[:10]}
</div>
<script>
function showTab(id) {{
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  event.target.classList.add('active');
}}
</script>
</body>
</html>"""

    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
    except Exception:
        pass  # never crash on report generation


# ─────────────────────────────────────────────
# Console summary
# ─────────────────────────────────────────────

def print_report_summary(data: dict) -> None:
    """Print a formatted summary box to the console after a session."""
    success   = data.get("success", False)
    password  = data.get("password")
    stats     = _compute_statistics(_attempt_history) if _attempt_history else {}
    elapsed_s = data.get("elapsed_s", data.get("elapsed", 0)) or 0
    attempts  = data.get("attempts", 0)

    # Compute speed directly from session data (not from stats, which lacks elapsed)
    speed_str = (
        f"{attempts / elapsed_s:.1f} attempts/s"
        if elapsed_s > 0 else "—"
    )

    log_section("Session Summary")

    rows = [
        ("Module",          data.get("module",   "—").upper()),
        ("Target",          data.get("target",   "—")),
        ("Username",        data.get("username", "—")),
        ("Attempts",        str(attempts)),
        ("Skipped",         str(data.get("skipped",  0))),
        ("Elapsed",         f"{elapsed_s:.2f}s"),
        ("Avg latency",     f"{stats.get('avg_latency_ms', 0):.0f}ms" if stats else "—"),
        ("Speed",           speed_str),
        ("Warnings",        str(stats.get("warning_count", 0))),
        ("Result",          colorize("SUCCESS ✓", Color.GREEN, Color.BOLD) if success
                            else colorize("NOT FOUND ✗", Color.RED)),
    ]
    if success and password:
        rows.append(("Password found", colorize(password, Color.GREEN, Color.BOLD)))

    col_w = max(len(k) for k, _ in rows) + 2
    for key, val in rows:
        label = colorize(f"{key:<{col_w}}", Color.CYAN)
        print(f"  {label} {val}")
    print()


# ─────────────────────────────────────────────
# Self-test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import random

    setup_logger(
        log_dir="logs",
        meta={"module": "http", "target": "http://localhost/login", "username": "admin"},
    )

    log_section("Logger Self-Test")
    log_info("Framework initialized")
    log_warn("This is a warning message")
    log_error("This is an error message")
    log_ai("AI assistant ready")

    log_section("Attempt Log Demo")
    protocols = ["http", "http", "http", "ssh", "ftp"]
    passwords = ["password", "admin123", "letmein", "toor", "admin@2002",
                 "123456", "qwerty", "pakistan786", "hunter2"]
    for i, pw in enumerate(passwords):
        proto = protocols[i % len(protocols)]
        lat   = round(random.uniform(20, 300), 1)
        ok    = pw == "hunter2"
        log_attempt(
            module      = proto,
            username    = "admin",
            password    = pw,
            success     = ok,
            reason      = "password auth succeeded" if ok else "incorrect credentials",
            latency_ms  = lat,
            target      = "http://localhost/login",
            status_code = 200 if ok else 401,
        )

    log_section("Progress Bar Demo")
    import time as _t
    for i in range(1, 21):
        log_progress(i, 20, found=(i == 20))
        _t.sleep(0.03)

    sample_report = {
        "module":    "http",
        "target":    "http://localhost/login",
        "username":  "admin",
        "usernames": ["admin"],
        "attempts":  len(passwords),
        "skipped":   2,
        "elapsed_s": 4.12,
        "success":   True,
        "password":  "hunter2",
        "port":      80,
    }
    print_report_summary(sample_report)
    path = save_report(sample_report)
    print(f"\nReport written to: {path}")
    print(f"HTML  written to: {path.replace('.json', '.html')}")
