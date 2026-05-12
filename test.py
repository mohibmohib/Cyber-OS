"""
test_framework.py — Full test suite for the CyberOS cybersecurity framework.

Tests every module without needing a real target server.
Run from the project root:
    python3 test_framework.py
    python3 test_framework.py --module http    # test one module only
    python3 test_framework.py --verbose        # show full output

Fixes applied vs original:
  - Test 7 (HTTP): _detect_fields → _extract_form_info, _is_success removed
                   (function was renamed in http.py v3.0)
  - Test 9 (SSH):  _parse_host_port → _parse_target
                   (function was renamed in ssh.py universal edition)
"""

import sys
import os
import time
import argparse
import threading
import types
import json
import asyncio
from datetime import datetime

# ── Make sure we run from project root ──────────────────────────
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from dotenv import load_dotenv
load_dotenv()


# ─────────────────────────────────────────────
# Terminal colors (no deps)
# ─────────────────────────────────────────────

RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
MAGENTA = "\033[95m"

def c(text, *codes): return "".join(codes) + str(text) + RESET
def ok(msg):   print(f"  {c('✓', GREEN, BOLD)} {msg}")
def fail(msg): print(f"  {c('✗', RED,   BOLD)} {msg}")
def warn(msg): print(f"  {c('⚠', YELLOW,BOLD)} {msg}")
def info(msg): print(f"  {c('→', CYAN)  } {msg}")
def section(title):
    print(f"\n{c('─'*55, DIM)}")
    print(f"  {c(title, CYAN, BOLD)}")
    print(f"{c('─'*55, DIM)}")


# ─────────────────────────────────────────────
# Test result tracker
# ─────────────────────────────────────────────

class Results:
    def __init__(self):
        self.passed  = 0
        self.failed  = 0
        self.skipped = 0
        self.errors  = []

    def record(self, name, passed, error=""):
        if passed:
            self.passed += 1
            ok(name)
        else:
            self.failed += 1
            self.errors.append((name, error))
            fail(f"{name}{c(f'  ← {error}', RED) if error else ''}")

    def skip(self, name, reason=""):
        self.skipped += 1
        warn(f"{name}  {c(f'(skipped: {reason})', DIM)}")

    def summary(self):
        total = self.passed + self.failed + self.skipped
        print(f"\n{c('═'*55, DIM)}")
        print(f"  {c('TEST SUMMARY', BOLD)}")
        print(f"{c('═'*55, DIM)}")
        print(f"  Total   : {total}")
        print(f"  {c('Passed', GREEN)}  : {self.passed}")
        print(f"  {c('Failed', RED)}  : {self.failed}")
        print(f"  {c('Skipped', YELLOW)} : {self.skipped}")
        if self.errors:
            print(f"\n  {c('Failed tests:', RED, BOLD)}")
            for name, err in self.errors:
                print(f"    {c('✗', RED)} {name}")
                if err:
                    print(f"      {c(err, DIM)}")
        print(f"{c('═'*55, DIM)}\n")
        return self.failed == 0


R = Results()


# ─────────────────────────────────────────────
# TEST 1 — Project structure
# ─────────────────────────────────────────────

def test_structure():
    section("1. Project structure")

    required_files = [
        "main.py",
        "config.py",
        ".env",
        "core/__init__.py",
        "core/logger.py",
        "core/orchestrator.py",
        "modules/__init__.py",
        "modules/http.py",
        "modules/ftp.py",
        "modules/ssh.py",
        "wordlist/__init__.py",
        "wordlist/generator.py",
        "web/__init__.py",
        "web/analyzer.py",
        "ai/__init__.py",
        "ai/assistant.py",
    ]

    for f in required_files:
        path   = os.path.join(ROOT, f)
        exists = os.path.isfile(path)
        R.record(f"File exists: {f}", exists,
                 "missing — create this file" if not exists else "")

    for d in ["logs", "reports"]:
        path = os.path.join(ROOT, d)
        os.makedirs(path, exist_ok=True)
        R.record(f"Directory exists: {d}/", os.path.isdir(path))


# ─────────────────────────────────────────────
# TEST 2 — Dependencies
# ─────────────────────────────────────────────

def test_dependencies():
    section("2. Python dependencies")

    packages = {
        "requests":  "pip3 install requests",
        "bs4":       "pip3 install beautifulsoup4",
        "paramiko":  "pip3 install paramiko",
        "dotenv":    "pip3 install python-dotenv",
        "groq":      "pip3 install groq",
        "aiohttp":   "pip3 install aiohttp",
    }

    for pkg, install_cmd in packages.items():
        try:
            __import__(pkg)
            R.record(f"Import: {pkg}", True)
        except ImportError:
            R.record(f"Import: {pkg}", False, install_cmd)

    major, minor = sys.version_info[:2]
    ok_version   = (major, minor) >= (3, 10)
    R.record(f"Python version: {major}.{minor} (need 3.10+)", ok_version,
             "upgrade Python" if not ok_version else "")


# ─────────────────────────────────────────────
# TEST 3 — Environment / API keys
# ─────────────────────────────────────────────

def test_env():
    section("3. Environment variables")

    groq_key   = os.environ.get("GROQ_API_KEY",   "")
    openai_key = os.environ.get("OPENAI_API_KEY",  "")

    if groq_key.startswith("gsk_"):
        R.record(f"GROQ_API_KEY set (gsk_...{groq_key[-4:]})", True)
    else:
        R.record("GROQ_API_KEY set", False,
                 "add GROQ_API_KEY=gsk_... to .env")

    if openai_key.startswith("sk-"):
        R.record(f"OPENAI_API_KEY set (sk-...{openai_key[-4:]})", True)
    else:
        R.skip("OPENAI_API_KEY", "optional — using Groq instead")


# ─────────────────────────────────────────────
# TEST 4 — Logger
# ─────────────────────────────────────────────

def test_logger():
    section("4. Logger (core/logger.py)")

    try:
        from core.logger import setup_logger, log_attempt, log_info, save_report
        R.record("Import core.logger", True)
    except ImportError as e:
        R.record("Import core.logger", False, str(e))
        return

    try:
        setup_logger(log_dir="logs", disabled=False)
        R.record("setup_logger() runs", True)
    except Exception as e:
        R.record("setup_logger() runs", False, str(e))

    try:
        log_attempt("http", "admin", "test123", False)
        log_attempt("ssh",  "root",  "toor",    True)
        R.record("log_attempt() works", True)
    except Exception as e:
        R.record("log_attempt() works", False, str(e))

    try:
        report_data = {
            "module": "http", "target": "http://localhost/login",
            "username": "admin", "usernames": ["admin"], "attempts": 10,
            "elapsed_s": 1.5, "success": True, "password": "test123",
            "port": 80, "skipped": 0,
        }
        path   = save_report(report_data, "reports/test_report.json")
        exists = os.path.isfile("reports/test_report.json")
        R.record("save_report() creates JSON file", exists)

        with open("reports/test_report.json") as f:
            data = json.load(f)
        R.record("JSON report is valid",          data.get("module") == "http")
        R.record("JSON report has statistics key", "statistics" in data)
        R.record("JSON report has attempt_log key","attempt_log" in data)
        R.record("HTML report created alongside", os.path.isfile("reports/test_report.html"))
        R.record(".jsonl log file created",
                 any(f.endswith(".jsonl") for f in os.listdir("logs")))
    except Exception as e:
        R.record("save_report() works", False, str(e))


# ─────────────────────────────────────────────
# TEST 5 — Wordlist generator
# ─────────────────────────────────────────────

def test_wordlist():
    section("5. Wordlist generator (wordlist/generator.py)")

    try:
        from wordlist.generator import generate, load_file, save_wordlist
        R.record("Import wordlist.generator", True)
    except ImportError as e:
        R.record("Import wordlist.generator", False, str(e))
        return

    try:
        words = generate("ali", "2002")
        R.record("generate() returns results",   len(words) > 0)
        R.record("generate() has 10+ passwords", len(words) >= 10)
        info(f"Generated {len(words)} passwords for 'ali/2002'")
    except Exception as e:
        R.record("generate() works", False, str(e))
        return

    try:
        has_name  = any("ali"  in w.lower() for w in words)
        has_year  = any("2002" in w          for w in words)
        has_combo = any("ali"  in w.lower() and "2002" in w for w in words)
        R.record("Results contain name variants",      has_name)
        R.record("Results contain year variants",      has_year)
        R.record("Results contain name+year combos",   has_combo)
    except Exception as e:
        R.record("Password pattern check", False, str(e))

    try:
        words2  = generate("ali", "2002", keywords=["lahore", "cricket"])
        has_kw  = any("lahore" in w.lower() or "cricket" in w.lower() for w in words2)
        R.record("Keywords included in output", has_kw)
        info(f"With keywords: {len(words2)} passwords")
    except Exception as e:
        R.record("Keywords work", False, str(e))

    try:
        save_wordlist(words[:20], "/tmp/test_wordlist.txt")
        loaded = load_file("/tmp/test_wordlist.txt")
        R.record("save_wordlist() + load_file() round-trip", len(loaded) == 20)
    except Exception as e:
        R.record("File save/load works", False, str(e))


# ─────────────────────────────────────────────
# TEST 6 — Web analyzer
# ─────────────────────────────────────────────

def test_web_analyzer():
    section("6. Web form analyzer (web/analyzer.py)")

    try:
        from web.analyzer import analyze_form, AnalysisReport
        R.record("Import web.analyzer", True)
    except ImportError as e:
        R.record("Import web.analyzer", False, str(e))
        return

    from http.server import HTTPServer, BaseHTTPRequestHandler

    MOCK_HTML = b"""<!DOCTYPE html><html><body>
    <form method="POST" action="/login">
      <input type="hidden"   name="_csrf"    value="tok123"/>
      <input type="text"     name="username" placeholder="Username" required/>
      <input type="password" name="password" placeholder="Password" required/>
      <div class="g-recaptcha"></div>
      <button type="submit">Login</button>
    </form></body></html>"""

    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Powered-By", "PHP/8.1")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-RateLimit-Limit", "10")
            self.send_header("Set-Cookie", "PHPSESSID=abc; HttpOnly; Secure")
            self.end_headers()
            self.wfile.write(MOCK_HTML)

    try:
        server = HTTPServer(("127.0.0.1", 17181), MockHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        time.sleep(0.2)

        report = analyze_form("http://127.0.0.1:17181/login", timeout=5)

        R.record("analyze_form() returns report",   isinstance(report, AnalysisReport))
        R.record("Detects login form",               len(report.forms) > 0)

        if report.forms:
            form = report.forms[0]
            R.record("Detects POST method",          form.method == "POST")
            R.record("Detects CSRF token",           form.csrf_token is not None)
            R.record("Detects CAPTCHA",              form.has_captcha)
            field_names = [f.name for f in form.fields]
            R.record("Detects username field",       "username" in field_names)
            R.record("Detects password field",       "password" in field_names)

        R.record("Detects security headers",         len(report.security_headers) > 0)
        R.record("Detects rate limiting",            len(report.rate_limit_signals) > 0)
        R.record("Detects PHP fingerprint",          "PHP" in report.tech_fingerprints)

        server.shutdown()

    except Exception as e:
        R.record("Web analyzer mock test", False, str(e))


# ─────────────────────────────────────────────
# TEST 7 — HTTP module
# ─────────────────────────────────────────────

def test_http_module():
    section("7. HTTP auth module (modules/http.py)")

    # ── Import: use the actual internal function names from http.py v3.0 ────
    try:
        from modules.http import try_login, _extract_form_info, _evaluate_response
        R.record("Import modules.http", True)
    except ImportError as e:
        R.record("Import modules.http", False, str(e))
        return

    from http.server import HTTPServer, BaseHTTPRequestHandler
    import urllib.parse

    class MockLoginServer(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""
            <html><head><title>Login</title></head><body>
            <form method="POST" action="/login">
              <input name="_csrf"    type="hidden" value="tok456"/>
              <input name="username" type="text"/>
              <input name="password" type="password"/>
              <input name="Login"    type="submit" value="Login"/>
            </form></body></html>""")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body   = urllib.parse.parse_qs(self.rfile.read(length).decode())
            pw     = body.get("password", [""])[0]
            if pw == "correct_pass":
                self.send_response(302)
                self.send_header("Location", "/dashboard")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><head><title>Login</title></head>"
                                 b"<body><p>Invalid username or password</p>"
                                 b"<form method='POST'><input type='password' name='password'/>"
                                 b"</form></body></html>")

    try:
        server = HTTPServer(("127.0.0.1", 17182), MockLoginServer)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        time.sleep(0.2)
        url = "http://127.0.0.1:17182/login"

        result_fail = try_login(url, "admin", "wrongpass", timeout=5)
        R.record("Wrong password returns False",
                 result_fail == False or (hasattr(result_fail, "success") and not result_fail.success))

        result_ok = try_login(url, "admin", "correct_pass", timeout=5)
        R.record("Correct password returns True",
                 result_ok == True or (hasattr(result_ok, "success") and result_ok.success))

        result_bad = try_login("http://127.0.0.1:1", "a", "b", timeout=2)
        R.record("Unreachable server returns False",
                 result_bad == False or (hasattr(result_bad, "success") and not result_bad.success))

        server.shutdown()
    except Exception as e:
        R.record("HTTP module mock test", False, str(e))

    # ── Field-extraction unit test using _extract_form_info (new API) ────────
    try:
        html = """<form method="POST" action="/auth">
          <input name="email"  type="email"/>
          <input name="passwd" type="password"/>
          <input name="token"  type="hidden" value="abc"/>
        </form>"""

        post_data, action, method = _extract_form_info(html, "testuser", "testpass")

        R.record("_extract_form_info() maps email field to username",
                 post_data.get("email") == "testuser")
        R.record("_extract_form_info() maps passwd field to password",
                 post_data.get("passwd") == "testpass")
        R.record("_extract_form_info() captures hidden token",
                 post_data.get("token") == "abc")
        R.record("_extract_form_info() returns POST method",
                 method.upper() == "POST")
    except Exception as e:
        R.record("_extract_form_info() unit test", False, str(e))


# ─────────────────────────────────────────────
# TEST 8 — FTP module
# ─────────────────────────────────────────────

def test_ftp_module():
    section("8. FTP auth module (modules/ftp.py)")

    try:
        from modules.ftp import try_login, _parse_host_port
        R.record("Import modules.ftp", True)
    except ImportError as e:
        R.record("Import modules.ftp", False, str(e))
        return

    parse_cases = [
        ("192.168.1.10",        "192.168.1.10", 21),
        ("192.168.1.10:2121",   "192.168.1.10", 2121),
        ("ftp://10.0.0.1",      "10.0.0.1",     21),
        ("ftp://10.0.0.1:2222", "10.0.0.1",     2222),
    ]
    for raw, exp_host, exp_port in parse_cases:
        host, port = _parse_host_port(raw)
        R.record(f"_parse_host_port('{raw}')",
                 host == exp_host and port == exp_port,
                 f"got {host}:{port}" if (host != exp_host or port != exp_port) else "")

    try:
        result = try_login("127.0.0.1:1", "admin", "pass", timeout=2)
        R.record("Unreachable FTP returns False",
                 result == False or (hasattr(result, "success") and not result.success))
    except Exception as e:
        R.record("Unreachable FTP returns False", False, str(e))


# ─────────────────────────────────────────────
# TEST 9 — SSH module
# ─────────────────────────────────────────────

def test_ssh_module():
    section("9. SSH auth module (modules/ssh.py)")

    # ── Import: _parse_target is the real name; alias it to _parse_host_port ─
    try:
        from modules.ssh import try_login, _parse_target as _parse_host_port
        R.record("Import modules.ssh", True)
    except ImportError as e:
        R.record("Import modules.ssh", False, str(e))
        return

    parse_cases = [
        ("192.168.1.10",        "192.168.1.10", 22),
        ("192.168.1.10:2222",   "192.168.1.10", 2222),
        ("ssh://10.0.0.1",      "10.0.0.1",     22),
        ("ssh://10.0.0.1:2222", "10.0.0.1",     2222),
    ]
    for raw, exp_host, exp_port in parse_cases:
        host, port = _parse_host_port(raw)
        R.record(f"_parse_host_port('{raw}')",
                 host == exp_host and port == exp_port,
                 f"got {host}:{port}" if (host != exp_host or port != exp_port) else "")

    try:
        result = try_login("127.0.0.1:1", "root", "toor", timeout=2)
        R.record("Unreachable SSH returns False",
                 result == False or (hasattr(result, "success") and not result.success))
    except Exception as e:
        R.record("Unreachable SSH returns False", False, str(e))

    try:
        import paramiko
        R.record("paramiko installed (required for SSH)", True)
    except ImportError:
        R.record("paramiko installed", False, "pip3 install paramiko")


# ─────────────────────────────────────────────
# TEST 10 — Orchestrator
# ─────────────────────────────────────────────

def test_orchestrator():
    section("10. Orchestrator (core/orchestrator.py)")

    try:
        from core.orchestrator import orchestrate
        R.record("Import core.orchestrator", True)
    except ImportError as e:
        R.record("Import core.orchestrator", False, str(e))
        return

    # Build a fake HTTP module
    fake_http  = types.ModuleType("modules.http")
    call_count = {"n": 0}

    def fake_try_login(target, username, password, timeout=10, **_kwargs):
        call_count["n"] += 1
        time.sleep(0.01)
        return password == "hunter2"

    fake_http.try_login = fake_try_login
    sys.modules["modules.http_test"] = fake_http

    import importlib
    original_import = importlib.import_module

    def patched_import(name, *args, **kwargs):
        if name == "modules.http":
            return fake_http
        return original_import(name, *args, **kwargs)

    try:
        importlib.import_module = patched_import

        wordlist = ["password", "123456", "admin", "letmein",
                    "qwerty",   "abc123", "welcome", "hunter2",
                    "monkey",   "dragon"]

        config = {
            "module":          "http",
            "target":          "http://127.0.0.1/login",
            "username":        "admin",
            "threads":         3,
            "timeout":         5,
            "delay":           0.0,
            "stop_on_success": True,
        }

        result = asyncio.run(orchestrate(config, wordlist))

        R.record("orchestrate() returns dict",        isinstance(result, dict))
        R.record("Result has 'success' key",          "success"  in result)
        R.record("Result has 'password' key",         "password" in result)
        R.record("Result has 'attempts' key",         "attempts" in result)
        R.record("Finds correct password (hunter2)",  result.get("password") == "hunter2")
        R.record("Reports success=True",              result.get("success")  == True)
        R.record("Password found correctly",
                 result.get("password") == "hunter2" and result.get("success") == True)

        info(f"Found '{result.get('password')}' in "
             f"{result.get('attempts')} attempts "
             f"({result.get('elapsed', result.get('elapsed_s', 0)):.2f}s)")

    except Exception as e:
        R.record("Orchestrator async test", False, str(e))
    finally:
        importlib.import_module = original_import


# ─────────────────────────────────────────────
# TEST 11 — AI assistant
# ─────────────────────────────────────────────

def test_ai_assistant():
    section("11. AI Assistant (ai/assistant.py)")

    try:
        from ai.assistant import chat, _detect_role, analyze_logs
        R.record("Import ai.assistant", True)
    except ImportError as e:
        R.record("Import ai.assistant", False, str(e))
        return

    role_tests = [
        ("how do I run the http module",    "command"),
        ("analyze the log file",            "log"),
        ("explain what CSRF is",            "educator"),
        ("generate a better wordlist",      "wordlist"),
        ("hello what can you do",           "default"),
    ]
    for msg, expected in role_tests:
        detected = _detect_role(msg)
        R.record(f"Role detection: '{msg[:30]}...' → {expected}",
                 detected == expected,
                 f"got '{detected}'" if detected != expected else "")

    groq_key = os.environ.get("GROQ_API_KEY", "")
    if not groq_key.startswith("gsk_"):
        R.skip("Live Groq API call", "GROQ_API_KEY not set")
        return

    try:
        info("Calling Groq API (llama-3.1-8b-instant)...")
        reply, history = chat(
            "Reply with exactly 5 words: CyberOS assistant is working correctly.",
            role="default"
        )
        R.record("Groq API call succeeds",   bool(reply))
        R.record("Reply is a string",        isinstance(reply, str))
        R.record("History is updated",       len(history) == 2)
        info(f"API reply: {reply[:80]}")
    except Exception as e:
        R.record("Groq API live call", False, str(e))

    try:
        tmp_log = "/tmp/test_session.log"
        with open(tmp_log, "w") as f:
            f.write("2024-01-01 12:00:00  INFO  [HTTP] admin:password → FAIL\n")
            f.write("2024-01-01 12:00:01  INFO  [HTTP] admin:admin123 → FAIL\n")
            f.write("2024-01-01 12:00:02  INFO  [HTTP] admin:hunter2  → SUCCESS\n")

        result = analyze_logs(tmp_log)
        R.record("analyze_logs() returns string", isinstance(result, str))
        R.record("analyze_logs() has content",    len(result) > 20)
        info(f"Log analysis: {result[:80]}...")
    except Exception as e:
        R.record("analyze_logs() works", False, str(e))


# ─────────────────────────────────────────────
# TEST 12 — Full CLI smoke test
# ─────────────────────────────────────────────

def test_cli():
    section("12. CLI interface (main.py)")

    try:
        import subprocess
        result = subprocess.run(
            ["python3", "main.py", "--help"],
            capture_output=True, text=True, timeout=10
        )
        R.record("main.py --help exits cleanly", result.returncode == 0)
        R.record("Help shows -m flag",   "-m"       in result.stdout)
        R.record("Help shows --target",  "--target" in result.stdout)
        R.record("Help shows --analyze", "--analyze" in result.stdout)
        R.record("Help shows --chat",    "--chat"   in result.stdout)
    except Exception as e:
        R.record("CLI --help test", False, str(e))

    try:
        from http.server import HTTPServer, BaseHTTPRequestHandler

        class SimpleHandler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b"<form method='POST'>"
                    b"<input name='username'/>"
                    b"<input name='password' type='password'/>"
                    b"</form>"
                )

        server = HTTPServer(("127.0.0.1", 17183), SimpleHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        time.sleep(0.2)

        result = subprocess.run(
            ["python3", "main.py", "--analyze", "http://127.0.0.1:17183/login"],
            capture_output=True, text=True, timeout=10
        )
        R.record("--analyze runs without crash", result.returncode == 0)
        R.record("--analyze detects form",
                 "POST" in result.stdout or "form" in result.stdout.lower())
        server.shutdown()
    except Exception as e:
        R.record("CLI --analyze test", False, str(e))


# ─────────────────────────────────────────────
# Argument parser
# ─────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(description="CyberOS framework test suite")
    p.add_argument("--module", choices=[
        "structure", "deps", "env", "logger",
        "wordlist",  "web",  "http", "ftp", "ssh",
        "orchestrator", "ai", "cli",
    ], help="Run only one test module")
    p.add_argument("--verbose", action="store_true", help="Show extra output")
    return p


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────

ALL_TESTS = {
    "structure":    test_structure,
    "deps":         test_dependencies,
    "env":          test_env,
    "logger":       test_logger,
    "wordlist":     test_wordlist,
    "web":          test_web_analyzer,
    "http":         test_http_module,
    "ftp":          test_ftp_module,
    "ssh":          test_ssh_module,
    "orchestrator": test_orchestrator,
    "ai":           test_ai_assistant,
    "cli":          test_cli,
}

if __name__ == "__main__":
    args = build_parser().parse_args()

    print(f"\n{c('CyberOS Framework — Test Suite', CYAN, BOLD)}")
    print(c(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  "
            f"Python {sys.version.split()[0]}  |  "
            f"Root: {ROOT}", DIM))

    if args.module:
        ALL_TESTS[args.module]()
    else:
        for test_fn in ALL_TESTS.values():
            test_fn()

    passed = R.summary()
    sys.exit(0 if passed else 1)
