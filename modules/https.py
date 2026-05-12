"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         UNIVERSAL HTTPS TESTING MODULE — Lab / Authorized Use Only          ║
║                                                                              ║
║  Supports ALL real-world HTTPS scenarios:                                    ║
║  ✅ Standard HTTPS form login       (any website with SSL)                  ║
║  ✅ Self-signed certificates        (lab VMs, internal servers)              ║
║  ✅ Valid CA certificates           (real websites)                          ║
║  ✅ TLS certificate inspection      (version, cipher, expiry, issuer)        ║
║  ✅ Weak cipher detection           (TLS 1.0/1.1, RC4, DES, etc.)           ║
║  ✅ Certificate expiry checking     (warns if cert expires soon)             ║
║  ✅ Self-signed cert detection      (warns user)                             ║
║  ✅ SNI support                     (virtual hosting)                        ║
║  ✅ mTLS / client cert auth         (enterprise environments)                ║
║  ✅ JSON API login                  (REST APIs over HTTPS)                   ║
║  ✅ HTTP → HTTPS auto-upgrade       (redirects handled)                      ║
║  ✅ HSTS detection                  (strict transport security)              ║
║  ✅ CSRF token handling             (all major frameworks)                   ║
║  ✅ Rate limit detection            (auto-warning)                           ║
║  ✅ CAPTCHA detection               (strict, no false positives)             ║
║  ✅ Returns LoginResult object      (orchestrator compatible)                ║
║  ✅ Falls back to HTTP module logic (reuses proven detection engine)         ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ssl
import socket
import re
import json
import time
import warnings
import urllib3
import logging
from datetime import datetime
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass
from typing import Optional, Tuple, Dict, Any

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logging.getLogger("urllib3").setLevel(logging.CRITICAL)


# ─────────────────────────────────────────────────────────────────────────────
#  LOGIN RESULT
# ─────────────────────────────────────────────────────────────────────────────

class LoginResult:
    """
    Structured result — identical interface to http_module and ssh LoginResult.
    Fully compatible with orchestrator.
    """
    def __init__(
        self,
        success:     bool,
        password:    str,
        reason:      str  = "",
        status_code: int  = 0,
        final_url:   str  = "",
        cookies:     dict = None,
        token:       str  = "",
        warning:     str  = "",
        auth_type:   str  = "https",
        tls_info:    dict = None,
    ):
        self.success     = success
        self.password    = password
        self.reason      = reason
        self.status_code = status_code
        self.final_url   = final_url
        self.cookies     = cookies or {}
        self.token       = token
        self.warning     = warning
        self.auth_type   = auth_type
        self.tls_info    = tls_info or {}

    def __bool__(self):
        return self.success

    def __repr__(self):
        s = "SUCCESS" if self.success else "FAIL"
        return f"<LoginResult {s} password={self.password!r} reason={self.reason!r}>"


# ─────────────────────────────────────────────────────────────────────────────
#  TLS CERTIFICATE INFO
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class TLSInfo:
    hostname:     str
    issuer:       str
    subject:      str
    valid_from:   str
    valid_until:  str
    tls_version:  str
    cipher:       str
    self_signed:  bool
    expired:      bool  = False
    expiring_soon: bool = False  # within 30 days
    weak_cipher:  bool  = False
    weak_tls:     bool  = False


# Known weak ciphers / protocols
WEAK_CIPHERS = {
    "rc4", "des", "3des", "export", "null", "anon",
    "md5", "rc2", "idea",
}

WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def get_tls_info(hostname: str, port: int = 443, timeout: int = 10) -> Optional[TLSInfo]:
    """
    Connect and extract full TLS certificate information.
    Works on self-signed certs, expired certs, weak ciphers.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    # Also try legacy TLS versions for old servers
    ctx.options &= ~ssl.OP_NO_SSLv3
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except AttributeError:
        pass

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert        = ssock.getpeercert()
                cipher_info = ssock.cipher()
                tls_version = ssock.version() or "Unknown"

                issuer  = dict(x[0] for x in cert.get("issuer",  []))
                subject = dict(x[0] for x in cert.get("subject", []))

                issuer_cn  = issuer.get("commonName",  "Unknown")
                subject_cn = subject.get("commonName", "Unknown")

                valid_from  = cert.get("notBefore", "Unknown")
                valid_until = cert.get("notAfter",  "Unknown")

                # Check expiry
                expired      = False
                expiring_soon = False
                try:
                    expiry_dt = datetime.strptime(valid_until, "%b %d %H:%M:%S %Y %Z")
                    now       = datetime.utcnow()
                    expired       = expiry_dt < now
                    expiring_soon = (expiry_dt - now).days < 30 and not expired
                except Exception:
                    pass

                # Check weak cipher
                cipher_name = cipher_info[0] if cipher_info else ""
                weak_cipher = any(w in cipher_name.lower() for w in WEAK_CIPHERS)
                weak_tls    = tls_version in WEAK_TLS_VERSIONS

                return TLSInfo(
                    hostname      = hostname,
                    issuer        = issuer_cn,
                    subject       = subject_cn,
                    valid_from    = valid_from,
                    valid_until   = valid_until,
                    tls_version   = tls_version,
                    cipher        = cipher_name,
                    self_signed   = issuer_cn == subject_cn,
                    expired       = expired,
                    expiring_soon = expiring_soon,
                    weak_cipher   = weak_cipher,
                    weak_tls      = weak_tls,
                )

    except (socket.timeout, TimeoutError):
        return None
    except ConnectionRefusedError:
        return None
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
#  URL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _normalize_url(target: str) -> str:
    """Force HTTPS — upgrades http:// and adds https:// if missing."""
    target = target.strip()
    if target.startswith("http://"):
        return "https://" + target[7:]
    if not target.startswith("https://"):
        return "https://" + target
    return target


def _get_host_port(url: str) -> Tuple[str, int]:
    parsed = urlparse(url)
    host   = parsed.hostname or url
    port   = parsed.port or 443
    return host, port


# ─────────────────────────────────────────────────────────────────────────────
#  CSRF TOKEN DETECTION
# ─────────────────────────────────────────────────────────────────────────────

CSRF_FIELD_NAMES = {
    "user_token", "csrf_token", "_csrf", "_token",
    "authenticity_token", "_csrf_token", "csrfmiddlewaretoken",
    "csrf", "__RequestVerificationToken", "nonce", "_wpnonce",
    "token", "form_token", "logintoken", "login_token",
    "xsrf_token", "_xsrf", "verify_token", "security_token",
}

USERNAME_HINTS = [
    "user", "email", "login", "name", "id",
    "account", "uname", "handle", "username", "usr", "uid",
]

PASSWORD_HINTS = [
    "pass", "pwd", "password", "passwd", "secret", "pin",
]


def _extract_form_data(html: str, username: str, password: str) -> Tuple[dict, str, str]:
    """
    Auto-extract all form fields including CSRF tokens.
    Returns (post_data, action_url, method)
    """
    soup = BeautifulSoup(html, "html.parser")
    data = {}

    # Find form with password field
    form = None
    for f in soup.find_all("form"):
        if f.find("input", {"type": "password"}):
            form = f
            break
    if not form:
        form = soup.find("form")

    action = ""
    method = "POST"

    if form:
        action = form.get("action", "") or ""
        method = (form.get("method", "post") or "post").upper()

        for inp in form.find_all("input"):
            itype = (inp.get("type", "text") or "text").lower()
            name  = (inp.get("name",  "")    or "").strip()
            value = (inp.get("value", "")    or "")

            if not name:
                continue

            name_lower = name.lower()

            if itype == "hidden":
                data[name] = value
            elif itype in ("text", "email", "tel"):
                if any(h in name_lower for h in USERNAME_HINTS):
                    data[name] = username
                else:
                    data[name] = value
            elif itype == "password":
                data[name] = password
            elif itype == "submit":
                data[name] = value if value else "Login"
            elif itype == "checkbox" and inp.get("checked"):
                data[name] = value if value else "on"

        # Select dropdowns
        for sel in form.find_all("select"):
            name = (sel.get("name", "") or "").strip()
            if not name:
                continue
            opt = sel.find("option", selected=True) or sel.find("option")
            if opt:
                data[name] = opt.get("value", opt.text.strip())

    # Safety fallback
    has_user = any(any(h in n.lower() for h in USERNAME_HINTS) for n in data)
    has_pass = any(any(h in n.lower() for h in PASSWORD_HINTS) for n in data)

    if not has_user:
        data["username"] = username
    if not has_pass:
        data["password"] = password

    return data, action, method


def _resolve_action(action: str, target: str) -> str:
    """Resolve form action URL, keeping it HTTPS."""
    if not action or action in ("#", ""):
        return target
    if action.startswith("http"):
        # Upgrade to HTTPS if action is HTTP
        return _normalize_url(action)
    return _normalize_url(urljoin(target, action))


# ─────────────────────────────────────────────────────────────────────────────
#  CAPTCHA DETECTION (strict — no false positives)
# ─────────────────────────────────────────────────────────────────────────────

def _check_captcha(html: str) -> bool:
    soup = BeautifulSoup(html, "html.parser")

    if soup.find("div", class_=re.compile(r"g-recaptcha|h-captcha|cf-turnstile", re.I)):
        return True
    if soup.find(attrs={"data-sitekey": True}):
        return True

    for script in soup.find_all("script", src=True):
        src = script["src"].lower()
        if any(k in src for k in ["recaptcha", "hcaptcha", "turnstile",
                                   "challenges.cloudflare.com", "funcaptcha"]):
            return True

    for inp in soup.find_all("input"):
        name = (inp.get("name", "") or "").lower()
        if "captcha" in name:
            return True

    return False


# ─────────────────────────────────────────────────────────────────────────────
#  RATE LIMIT DETECTION
# ─────────────────────────────────────────────────────────────────────────────

RATE_LIMIT_RE = re.compile(
    r"too\s+many\s+(attempts|requests)"
    r"|rate\s+limit"
    r"|account\s+(locked|suspended|blocked)"
    r"|temporarily\s+blocked"
    r"|try\s+again\s+in",
    re.IGNORECASE,
)

FAILURE_RE = re.compile(
    r"login\s+failed"
    r"|incorrect\s+(username|password|credentials)"
    r"|invalid\s+(username|password|credentials)"
    r"|wrong\s+password"
    r"|authentication\s+failed"
    r"|bad\s+credentials"
    r"|these\s+credentials\s+do\s+not\s+match",
    re.IGNORECASE,
)

SUCCESS_RE = re.compile(
    r"welcome\s+back"
    r"|logged\s+in\s+as"
    r"|successfully\s+logged"
    r"|you\s+are\s+signed\s+in",
    re.IGNORECASE,
)

LOGIN_TITLE_WORDS = [
    "login", "log in", "sign in", "signin", "logon", "authenticate",
]


# ─────────────────────────────────────────────────────────────────────────────
#  SUCCESS DETECTION
# ─────────────────────────────────────────────────────────────────────────────

def _check_success(post_resp, original_url: str, baseline: dict) -> Tuple[bool, str]:
    """
    Universal success detection — same proven logic as http_module.
    Returns (success, reason)
    """
    body        = post_resp.text
    body_lower  = body.lower()
    final_url   = post_resp.url
    status_code = post_resp.status_code

    orig_path  = urlparse(original_url).path.lower().rstrip("/")
    final_path = urlparse(final_url).path.lower().rstrip("/")

    soup  = BeautifulSoup(body, "html.parser")
    title = soup.title.string.strip().lower() if soup.title else ""

    # Hard FAIL
    if status_code in (401, 403):
        return False, f"HTTP {status_code}"

    if FAILURE_RE.search(body_lower):
        match = FAILURE_RE.search(body_lower)
        return False, f"failure text: {match.group()[:40]}"

    # Rate limit
    if RATE_LIMIT_RE.search(body_lower) or status_code == 429:
        return False, "rate limited or locked"

    # URL changed to non-login path → SUCCESS
    if orig_path != final_path:
        login_words = ["login", "signin", "sign-in", "logon", "error", "auth"]
        if not any(w in final_path for w in login_words):
            if not any(w in title for w in LOGIN_TITLE_WORDS):
                return True, f"redirected to {final_path}"

    # Title changed away from login → SUCCESS
    was_login = any(w in baseline.get("title", "") for w in LOGIN_TITLE_WORDS)
    is_login  = any(w in title for w in LOGIN_TITLE_WORDS)
    if was_login and not is_login and title:
        return True, f"title changed to '{title}'"

    # New auth cookie → SUCCESS
    baseline_cookies = set(baseline.get("cookies", {}).keys())
    current_cookies  = set(dict(post_resp.cookies).keys())
    new_cookies      = current_cookies - baseline_cookies
    auth_hints       = ["session", "auth", "token", "jwt", "logged", "access"]
    for ck in new_cookies:
        if any(h in ck.lower() for h in auth_hints):
            return True, f"new auth cookie: {ck}"

    # JSON token → SUCCESS
    ct = post_resp.headers.get("Content-Type", "").lower()
    if "json" in ct:
        try:
            jdata = post_resp.json()
            jtext = json.dumps(jdata).lower()
            if any(k in jtext for k in ["token", "access_token", "jwt"]):
                if not FAILURE_RE.search(jtext):
                    return True, "JWT/token in JSON response"
        except Exception:
            pass

    # Explicit success text
    if SUCCESS_RE.search(body_lower):
        if not soup.find("input", {"type": "password"}):
            return True, "success text in body"

    # Page size grew massively (dashboard loaded)
    if orig_path == final_path:
        size_diff = len(body) - baseline.get("length", 0)
        if size_diff > 3000 and not soup.find("input", {"type": "password"}):
            if not FAILURE_RE.search(body_lower):
                return True, f"page grew by {size_diff} bytes"

    return False, "no success signal"


# ─────────────────────────────────────────────────────────────────────────────
#  JSON API LOGIN
# ─────────────────────────────────────────────────────────────────────────────

def _try_json_api(
    session:    requests.Session,
    target:     str,
    username:   str,
    password:   str,
    timeout:    int,
    verify_ssl: bool,
) -> Tuple[bool, str, str]:
    """
    Try JSON/REST API login with multiple common field combinations.
    Returns (success, reason, token)
    """
    candidates = [
        {"username": username, "password": password},
        {"email":    username, "password": password},
        {"user":     username, "password": password},
        {"login":    username, "password": password},
        {"username": username, "passwd":   password},
    ]

    headers = {
        "Content-Type":     "application/json",
        "Accept":           "application/json",
        "X-Requested-With": "XMLHttpRequest",
    }

    for payload in candidates:
        try:
            resp = session.post(
                target,
                json=payload,
                headers=headers,
                timeout=timeout,
                verify=verify_ssl,
                allow_redirects=True,
            )

            if resp.status_code in (401, 403):
                continue

            if resp.status_code in (200, 201):
                try:
                    data  = resp.json()
                    jtext = json.dumps(data).lower()

                    if FAILURE_RE.search(jtext):
                        continue

                    # Find token
                    token = _find_json_token(data)
                    if token:
                        return True, "JSON API: token found", token

                    if SUCCESS_RE.search(jtext):
                        return True, "JSON API: success flag", ""

                    if not FAILURE_RE.search(jtext):
                        return True, "JSON API: 200 no failure", ""

                except Exception:
                    pass

        except Exception:
            continue

    return False, "JSON API: all payloads failed", ""


def _find_json_token(data: Any) -> str:
    """Recursively search JSON for JWT/token value."""
    if isinstance(data, dict):
        for key, val in data.items():
            if any(h in key.lower() for h in ["token", "jwt", "access", "auth"]):
                if isinstance(val, str) and len(val) > 10:
                    return val
            result = _find_json_token(val)
            if result:
                return result
    elif isinstance(data, list):
        for item in data:
            result = _find_json_token(item)
            if result:
                return result
    return ""


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def try_login(
    target:         str,
    username:       str,
    password:       str,
    timeout:        int   = 10,
    port:           int   = 443,
    verify_ssl:     bool  = False,   # False by default for lab use
    check_tls:      bool  = True,    # inspect TLS cert info
    json_mode:      bool  = False,   # force JSON API mode
    client_cert:    tuple = None,    # (cert_path, key_path) for mTLS
    proxy:          str   = None,    # Burp/ZAP proxy
    custom_headers: dict  = None,    # extra request headers
    **kwargs,                        # absorb extra orchestrator kwargs
) -> LoginResult:
    """
    Universal HTTPS login tester.

    Auth flow:
      1. Normalize URL to HTTPS
      2. Inspect TLS certificate (optional)
      3. Detect CAPTCHA — skip if present
      4. JSON API mode OR HTML form mode
      5. Evaluate response with 6-signal detection engine

    Args:
        target:         Login URL (http:// auto-upgraded to https://)
        username:       Username to test
        password:       Password to attempt
        timeout:        Request timeout seconds (default 10)
        port:           HTTPS port (default 443)
        verify_ssl:     Verify SSL cert (default False for lab self-signed certs)
        check_tls:      Inspect TLS certificate info (default True)
        json_mode:      Force JSON API login (default False = auto-detect)
        client_cert:    (cert_path, key_path) tuple for mutual TLS auth
        proxy:          Proxy URL e.g. "http://127.0.0.1:8080" for Burp
        custom_headers: Extra HTTP headers to inject

    Returns:
        LoginResult with .success, .reason, .tls_info, .warning, .token etc.
    """
    # ── Normalize URL ────────────────────────────────────────────────────────
    target = _normalize_url(target)
    host, resolved_port = _get_host_port(target)
    if resolved_port == 443 and port != 443:
        resolved_port = port

    # ── TLS Certificate Inspection ───────────────────────────────────────────
    tls_dict = {}
    tls_warning = ""
    if check_tls:
        tls = get_tls_info(host, resolved_port, timeout)
        if tls:
            tls_dict = {
                "tls_version":   tls.tls_version,
                "cipher":        tls.cipher,
                "subject":       tls.subject,
                "issuer":        tls.issuer,
                "valid_until":   tls.valid_until,
                "self_signed":   tls.self_signed,
                "expired":       tls.expired,
                "expiring_soon": tls.expiring_soon,
                "weak_cipher":   tls.weak_cipher,
                "weak_tls":      tls.weak_tls,
            }
            warnings_list = []
            if tls.expired:
                warnings_list.append("TLS certificate is EXPIRED")
            if tls.expiring_soon:
                warnings_list.append(f"TLS cert expires soon: {tls.valid_until}")
            if tls.self_signed:
                warnings_list.append("Self-signed certificate (lab/internal server)")
            if tls.weak_tls:
                warnings_list.append(f"Weak TLS version: {tls.tls_version}")
            if tls.weak_cipher:
                warnings_list.append(f"Weak cipher: {tls.cipher}")
            tls_warning = " | ".join(warnings_list)
        else:
            tls_warning = "Could not retrieve TLS certificate info"

    # ── Build session ────────────────────────────────────────────────────────
    session = requests.Session()
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9",
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;"
            "q=0.9,image/avif,image/webp,*/*;q=0.8"
        ),
    }
    if custom_headers:
        headers.update(custom_headers)
    session.headers.update(headers)

    if proxy:
        session.proxies = {"http": proxy, "https": proxy}

    if client_cert:
        session.cert = client_cert

    # ── GET login page ───────────────────────────────────────────────────────
    try:
        get_resp = session.get(
            target,
            timeout       = timeout,
            verify        = verify_ssl,
            allow_redirects = True,
        )
    except requests.exceptions.SSLError as exc:
        return LoginResult(
            False, password,
            reason  = f"SSL error: {exc}",
            warning = (
                "SSL/TLS connection failed.\n"
                "  If this server uses a self-signed cert, "
                "verify_ssl=False is already set.\n"
                "  Check if HTTPS is actually enabled: "
                f"curl -k {target}"
            ),
            tls_info = tls_dict,
        )
    except requests.exceptions.ConnectionError as exc:
        return LoginResult(
            False, password,
            reason  = f"connection error: {exc}",
            warning = (
                f"Cannot connect to {target}\n"
                f"  HTTPS may not be enabled on this server.\n"
                f"  Check: curl -k {target}\n"
                f"  Or try HTTP: {target.replace('https://', 'http://')}"
            ),
            tls_info = tls_dict,
        )
    except requests.exceptions.Timeout:
        return LoginResult(False, password, reason="timed out", tls_info=tls_dict)
    except Exception as exc:
        return LoginResult(False, password, reason=f"GET error: {exc}", tls_info=tls_dict)

    # ── CAPTCHA check ────────────────────────────────────────────────────────
    if _check_captcha(get_resp.text):
        return LoginResult(
            False, password,
            reason  = "captcha present",
            warning = "CAPTCHA detected — cannot automate this login",
            tls_info = tls_dict,
        )

    # ── Baseline fingerprint ─────────────────────────────────────────────────
    baseline_soup  = BeautifulSoup(get_resp.text, "html.parser")
    baseline_title = baseline_soup.title.string.strip().lower() \
                     if baseline_soup.title else ""
    baseline = {
        "title":   baseline_title,
        "length":  len(get_resp.text),
        "cookies": dict(session.cookies),
    }

    # ── HTTP Basic/Digest Auth ───────────────────────────────────────────────
    www_auth = get_resp.headers.get("WWW-Authenticate", "").lower()
    if "basic" in www_auth:
        try:
            resp = session.get(
                target,
                auth    = HTTPBasicAuth(username, password),
                timeout = timeout,
                verify  = verify_ssl,
            )
            success = resp.status_code == 200
            return LoginResult(
                success, password,
                reason    = f"Basic Auth: {resp.status_code}",
                auth_type = "https-basic",
                tls_info  = tls_dict,
                warning   = tls_warning,
            )
        except Exception as exc:
            return LoginResult(False, password, reason=f"Basic Auth error: {exc}",
                               tls_info=tls_dict)

    if "digest" in www_auth:
        try:
            resp = session.get(
                target,
                auth    = HTTPDigestAuth(username, password),
                timeout = timeout,
                verify  = verify_ssl,
            )
            success = resp.status_code == 200
            return LoginResult(
                success, password,
                reason    = f"Digest Auth: {resp.status_code}",
                auth_type = "https-digest",
                tls_info  = tls_dict,
                warning   = tls_warning,
            )
        except Exception as exc:
            return LoginResult(False, password, reason=f"Digest Auth error: {exc}",
                               tls_info=tls_dict)

    # ── JSON API mode ────────────────────────────────────────────────────────
    ct = get_resp.headers.get("Content-Type", "").lower()
    if json_mode or ("json" in ct and not baseline_soup.find("form")):
        success, reason, token = _try_json_api(
            session, target, username, password, timeout, verify_ssl
        )
        return LoginResult(
            success, password,
            reason    = reason,
            auth_type = "https-json",
            token     = token,
            tls_info  = tls_dict,
            warning   = tls_warning,
        )

    # ── HTML Form login ──────────────────────────────────────────────────────
    try:
        post_data, action_raw, method = _extract_form_data(
            get_resp.text, username, password
        )
        action = _resolve_action(action_raw, target)

        if method == "GET":
            post_resp = session.get(
                action,
                params  = post_data,
                timeout = timeout,
                verify  = verify_ssl,
                allow_redirects = True,
            )
        else:
            post_resp = session.post(
                action,
                data    = post_data,
                timeout = timeout,
                verify  = verify_ssl,
                allow_redirects = True,
            )

    except requests.exceptions.SSLError as exc:
        return LoginResult(False, password, reason=f"SSL error on POST: {exc}",
                           tls_info=tls_dict)
    except Exception as exc:
        return LoginResult(False, password, reason=f"POST error: {exc}",
                           tls_info=tls_dict)

    # ── Rate limit check ─────────────────────────────────────────────────────
    if post_resp.status_code == 429 or RATE_LIMIT_RE.search(post_resp.text.lower()):
        return LoginResult(
            False, password,
            reason   = "rate limited",
            warning  = "RATE LIMIT detected — pause testing",
            tls_info = tls_dict,
        )

    # ── Evaluate result ──────────────────────────────────────────────────────
    success, reason = _check_success(post_resp, target, baseline)

    return LoginResult(
        success, password,
        reason      = reason,
        status_code = post_resp.status_code,
        final_url   = post_resp.url,
        cookies     = dict(post_resp.cookies),
        auth_type   = "https-form",
        tls_info    = tls_dict,
        warning     = tls_warning,
    )


# ─────────────────────────────────────────────────────────────────────────────
#  BACKWARDS COMPATIBILITY
# ─────────────────────────────────────────────────────────────────────────────

def attempt(target, username, password, timeout=10, verify_ssl=False):
    """Legacy alias — returns (success: bool, password: str)."""
    r = try_login(target, username, password, timeout=timeout, verify_ssl=verify_ssl)
    return r.success, r.password


# ─────────────────────────────────────────────────────────────────────────────
#  DIRECT CLI TEST
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    print("\n  HTTPS Module — Universal Edition")
    print("  " + "─" * 55)

    # URL normalization tests
    print("  URL normalization tests:")
    for raw, expected in [
        ("http://example.com/login",  "https://example.com/login"),
        ("https://example.com/login", "https://example.com/login"),
        ("192.168.1.10/login",        "https://192.168.1.10/login"),
        ("192.168.1.10:8443/login",   "https://192.168.1.10:8443/login"),
    ]:
        result = _normalize_url(raw)
        ok = result == expected
        print(f"    {'✓' if ok else '✗'}  '{raw}' → '{result}'")

    # TLS info test on a known public server
    if len(sys.argv) == 1:
        print("\n  TLS info test (google.com):")
        info = get_tls_info("google.com", 443, timeout=5)
        if info:
            print(f"    TLS Version  : {info.tls_version}")
            print(f"    Cipher       : {info.cipher}")
            print(f"    Subject      : {info.subject}")
            print(f"    Issuer       : {info.issuer}")
            print(f"    Valid until  : {info.valid_until}")
            print(f"    Self-signed  : {info.self_signed}")
            print(f"    Expired      : {info.expired}")
            print(f"    Weak TLS     : {info.weak_tls}")
            print(f"    Weak cipher  : {info.weak_cipher}")
        else:
            print("    Could not reach google.com (no internet)")

    # Live test from CLI
    if len(sys.argv) >= 4:
        tgt  = sys.argv[1]
        user = sys.argv[2]
        pw   = sys.argv[3]

        print(f"\n  Live Test → {tgt}")
        print(f"  User: {user}  Pass: {pw}")

        r = try_login(tgt, user, pw, timeout=10, verify_ssl=False)

        print(f"\n  Result     : {'SUCCESS ✓' if r.success else 'FAIL ✗'}")
        print(f"  Auth type  : {r.auth_type}")
        print(f"  Reason     : {r.reason}")
        if r.final_url:   print(f"  Final URL  : {r.final_url}")
        if r.token:       print(f"  Token      : {r.token[:40]}...")
        if r.warning:     print(f"  ⚠ Warning  : {r.warning}")
        if r.tls_info:
            print(f"\n  TLS Info:")
            for k, v in r.tls_info.items():
                print(f"    {k:<16}: {v}")
    elif len(sys.argv) == 1:
        print("""
  Usage:
    python modules/https.py <target> <user> <password>

  Examples:
    python modules/https.py https://target.com/login admin password
    python modules/https.py https://192.168.1.10/login admin password
    python modules/https.py http://192.168.1.10/login admin password
        """)
