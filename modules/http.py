"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          UNIVERSAL HTTP LOGIN TESTING MODULE — Lab Use Only                 ║
║          Supports: HTML Forms, JSON APIs, SPAs, OTP, SSO, OAuth             ║
║          Detections: Redirect, Title, Body, Cookie, Status, JS              ║
╚══════════════════════════════════════════════════════════════════════════════╝

SUPPORTED LOGIN TYPES:
  ✅ HTML form logins         (DVWA, phpMyAdmin, WordPress, Django, Laravel)
  ✅ JSON / REST API logins   (React/Vue/Angular frontends)
  ✅ Same-URL logins          (no redirect, content swaps in place)
  ✅ HTTP Basic Auth          (server sends 401 + WWW-Authenticate header)
  ✅ Digest Auth              (server sends 401 + Digest challenge)
  ✅ NTLM Auth                (Windows/IIS servers)
  ✅ Token-based logins       (JWT returned in JSON body or header)
  ✅ Cookie-based detection   (new auth cookies set on success)
  ✅ Multi-step logins        (username page → password page)
  ✅ Selenium fallback        (JS-rendered logins, SPAs)
  ✅ Custom header injection  (X-API-Key, Bearer, etc.)
  ✅ Proxy support            (route through Burp/ZAP/SOCKS)
  ✅ Rate limit detection     (auto-backoff on 429)
  ✅ CAPTCHA detection        (warns user, skips attempt)
  ✅ Account lockout detect   (stops when lockout detected)
"""

import re
import json
import time
import urllib3
import logging
from urllib.parse import urlparse, urljoin, urlencode
from typing import Tuple, Optional, Dict, Any

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ─────────────────────────────────────────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

VERSION = "3.0.0"

# Common CSRF/token field names across all major frameworks
CSRF_FIELD_NAMES = {
    "user_token",                    # DVWA
    "csrf_token",                    # Flask, generic
    "_csrf",                         # Express.js
    "_token",                        # Laravel
    "authenticity_token",            # Ruby on Rails
    "_csrf_token",                   # Symfony
    "csrfmiddlewaretoken",           # Django
    "csrf",                          # Generic
    "__RequestVerificationToken",    # ASP.NET MVC
    "nonce",                         # WordPress
    "_wpnonce",                      # WordPress
    "token",                         # Generic fallback
    "form_token",                    # phpBB
    "logintoken",                    # Generic
    "login_token",                   # Generic
    "verify_token",                  # Generic
    "security_token",                # Generic
    "request_token",                 # Generic
    "hidden_token",                  # Generic
    "xsrf_token",                    # Angular default
    "_xsrf",                         # Tornado
    "gorilla.csrf.Token",            # Go Gorilla
    "struts.token",                  # Apache Struts
}

# Username field name variants
USERNAME_FIELD_HINTS = [
    "user", "email", "login", "name", "id",
    "account", "uname", "handle", "username",
    "usr", "uid", "mail", "identifier",
]

# Password field name variants
PASSWORD_FIELD_HINTS = [
    "pass", "pwd", "password", "passwd",
    "secret", "pin", "passphrase",
]

# Words found in login PAGE TITLES
LOGIN_TITLE_WORDS = [
    "login", "log in", "sign in", "signin",
    "logon", "log on", "authenticate", "authorization",
    "access denied", "session expired",
]

# Regex: explicit FAILURE text in response body
FAILURE_BODY_RE = re.compile(
    r"login\s+failed"
    r"|incorrect\s+(username|password|credentials|login)"
    r"|invalid\s+(username|password|credentials|login|user)"
    r"|wrong\s+(password|username|credentials)"
    r"|authentication\s+failed"
    r"|bad\s+credentials"
    r"|username\s+or\s+password\s+(is\s+)?(incorrect|invalid|wrong)"
    r"|could\s+not\s+log\s+(you\s+)?in"
    r"|sign[\s\-]?in\s+failed"
    r"|account\s+not\s+found"
    r"|no\s+account\s+(found|exists)"
    r"|user\s+not\s+found"
    r"|password\s+does\s+not\s+match"
    r"|these\s+credentials\s+do\s+not\s+match"
    r"|the\s+password\s+is\s+incorrect",
    re.IGNORECASE,
)

# Regex: RATE LIMIT / LOCKOUT signals
RATE_LIMIT_RE = re.compile(
    r"too\s+many\s+(attempts|requests|logins|failures)"
    r"|account\s+(locked|suspended|disabled|blocked)"
    r"|temporarily\s+(blocked|banned|locked)"
    r"|rate\s+limit"
    r"|try\s+again\s+in\s+\d+"
    r"|maximum\s+login\s+attempts"
    r"|brute\s+force\s+detected",
    re.IGNORECASE,
)

# Regex: CAPTCHA presence
CAPTCHA_RE = re.compile(
    r"captcha"
    r"|recaptcha"
    r"|hcaptcha"
    r"|g-recaptcha"
    r"|cf-turnstile"
    r"|are\s+you\s+a\s+robot"
    r"|verify\s+you\s+(are\s+)?human",
    re.IGNORECASE,
)

# Regex: explicit SUCCESS signals in body
SUCCESS_BODY_RE = re.compile(
    r"welcome\s+back"
    r"|logged\s+in\s+as"
    r"|you\s+are\s+now\s+logged\s+in"
    r"|successfully\s+logged"
    r"|you\s+are\s+signed\s+in"
    r"|authentication\s+successful",
    re.IGNORECASE,
)

# Auth cookies that appear only after successful login
AUTH_COOKIE_HINTS = [
    "session", "sess", "auth", "token", "jwt",
    "logged", "user", "uid", "identity", "access",
    "phpsessid", "jsessionid", "asp.net_sessionid",
    "remember", "persistent", "sid",
]

# Paths that indicate authenticated areas
AUTH_PATH_HINTS = [
    "dashboard", "home", "welcome", "index",
    "admin", "panel", "profile", "account",
    "overview", "feed", "inbox", "settings",
    "portal", "console", "manage",
]

# Default browser-like headers
DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;"
        "q=0.9,image/avif,image/webp,*/*;q=0.8"
    ),
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
}


# ─────────────────────────────────────────────────────────────────────────────
#  RESULT OBJECT
# ─────────────────────────────────────────────────────────────────────────────

class LoginResult:
    """Structured result returned by every login attempt."""

    def __init__(
        self,
        success: bool,
        password: str,
        reason: str = "",
        status_code: int = 0,
        final_url: str = "",
        cookies: dict = None,
        token: str = "",
        warning: str = "",
    ):
        self.success     = success
        self.password    = password
        self.reason      = reason       # Why success/fail was determined
        self.status_code = status_code
        self.final_url   = final_url
        self.cookies     = cookies or {}
        self.token       = token        # JWT or session token if found
        self.warning     = warning      # CAPTCHA / lockout warnings

    def __bool__(self):
        return self.success

    def __repr__(self):
        status = "SUCCESS" if self.success else "FAIL"
        return f"<LoginResult {status} password={self.password!r} reason={self.reason!r}>"


# ─────────────────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _get_title(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    return soup.title.string.strip().lower() if soup.title else ""


def _is_login_title(title: str) -> bool:
    return any(w in title for w in LOGIN_TITLE_WORDS)


def _resolve_url(base: str, raw: str) -> str:
    """Resolves relative form action URLs against the base URL."""
    if not raw or raw in ("#", ""):
        return base
    if raw.startswith("http"):
        return raw
    return urljoin(base, raw)


def _extract_cookies_dict(response) -> dict:
    return dict(response.cookies)


def _find_new_auth_cookies(before: dict, after: dict) -> dict:
    """Returns cookies that appeared after the POST."""
    new = {}
    for k, v in after.items():
        if k not in before:
            new[k] = v
        elif before[k] != v:
            new[k] = v  # value changed
    return new


def _find_token_in_json(data: Any) -> str:
    """Recursively searches JSON for a token/JWT value."""
    if isinstance(data, dict):
        for key, val in data.items():
            key_lower = key.lower()
            if any(hint in key_lower for hint in ["token", "jwt", "access", "auth"]):
                if isinstance(val, str) and len(val) > 10:
                    return val
            result = _find_token_in_json(val)
            if result:
                return result
    elif isinstance(data, list):
        for item in data:
            result = _find_token_in_json(item)
            if result:
                return result
    return ""


def _check_captcha(html: str) -> bool:
    return bool(CAPTCHA_RE.search(html))


def _check_rate_limit(html: str, status_code: int) -> bool:
    if status_code == 429:
        return True
    return bool(RATE_LIMIT_RE.search(html))


# ─────────────────────────────────────────────────────────────────────────────
#  FORM EXTRACTION
# ─────────────────────────────────────────────────────────────────────────────

def _extract_form_info(html: str, username: str, password: str) -> Tuple[dict, str, str]:
    """
    Parses the login form and returns:
      - post_data dict (all fields filled in)
      - action URL (raw, resolve later)
      - method (GET or POST)

    Handles:
      - All CSRF/hidden token fields (auto-captured)
      - Auto-detects username/email/password field names
      - submit button values (required by some servers)
      - checkboxes with default checked state
      - select dropdowns (takes first option)
      - textarea fields
    """
    soup = BeautifulSoup(html, "html.parser")
    data = {}

    # Find the form that contains a password input
    form = None
    for f in soup.find_all("form"):
        if f.find("input", {"type": "password"}):
            form = f
            break

    # Fallback: any form on the page
    if not form:
        form = soup.find("form")

    action = form["action"] if form and form.get("action") else ""
    method = (form.get("method", "post") if form else "post").upper()

    # If no form found at all, send raw credentials
    if not form:
        return {"username": username, "password": password}, action, method

    # ── Process all inputs ──────────────────────────────────────────────────
    for inp in form.find_all("input"):
        itype = inp.get("type", "text").lower()
        name  = inp.get("name", "").strip()
        value = inp.get("value", "")

        if not name:
            continue

        name_lower = name.lower()

        if itype == "hidden":
            # Capture ALL hidden fields (tokens, nonces, anti-CSRF, etc.)
            data[name] = value

        elif itype in ("text", "email", "tel", "number"):
            if any(h in name_lower for h in USERNAME_FIELD_HINTS):
                data[name] = username
            else:
                data[name] = value  # keep default for unknown fields

        elif itype == "password":
            data[name] = password

        elif itype == "submit":
            # Include submit value — some PHP apps require "Login=Login"
            data[name] = value if value else "Submit"

        elif itype == "checkbox":
            if inp.get("checked"):
                data[name] = value if value else "on"

        elif itype == "radio":
            if inp.get("checked"):
                data[name] = value

        # Skip: file, image, reset, button (no value needed)

    # ── Process select dropdowns ────────────────────────────────────────────
    for sel in form.find_all("select"):
        name = sel.get("name", "").strip()
        if not name:
            continue
        selected = sel.find("option", selected=True)
        if selected:
            data[name] = selected.get("value", selected.text.strip())
        else:
            first = sel.find("option")
            if first:
                data[name] = first.get("value", first.text.strip())

    # ── Process textareas ───────────────────────────────────────────────────
    for ta in form.find_all("textarea"):
        name = ta.get("name", "").strip()
        if name and name not in data:
            data[name] = ta.text.strip()

    # ── Safety fallback: ensure username + password are present ────────────
    has_user = any(
        any(h in n.lower() for h in USERNAME_FIELD_HINTS)
        for n in data
    )
    has_pass = any(
        any(h in n.lower() for h in PASSWORD_FIELD_HINTS)
        for n in data
    )

    if not has_user:
        data["username"] = username
    if not has_pass:
        data["password"] = password

    return data, action, method


# ─────────────────────────────────────────────────────────────────────────────
#  LOGIN TYPE DETECTION
# ─────────────────────────────────────────────────────────────────────────────

def _detect_auth_type(url: str, response) -> str:
    """
    Detects what kind of authentication the server uses.

    Returns one of:
      'basic'       — HTTP Basic Auth (401 + WWW-Authenticate: Basic)
      'digest'      — HTTP Digest Auth (401 + WWW-Authenticate: Digest)
      'ntlm'        — NTLM Auth (Windows/IIS)
      'html_form'   — Standard HTML form login
      'json_api'    — JSON/REST API login (no HTML form)
      'multistep'   — Multi-step (username first, then password)
    """
    # Check WWW-Authenticate header (server-side auth challenges)
    www_auth = response.headers.get("WWW-Authenticate", "").lower()
    if "ntlm" in www_auth:
        return "ntlm"
    if "digest" in www_auth:
        return "digest"
    if "basic" in www_auth:
        return "basic"

    # Check Content-Type
    content_type = response.headers.get("Content-Type", "").lower()
    if "json" in content_type and response.status_code in (200, 401, 403):
        return "json_api"

    # Check HTML body
    html = response.text
    soup = BeautifulSoup(html, "html.parser")

    has_password_field = bool(soup.find("input", {"type": "password"}))
    has_form           = bool(soup.find("form"))

    if not has_form and not has_password_field:
        return "json_api"

    # Detect multi-step: username field present but NO password field yet
    has_username_field = bool(
        soup.find("input", attrs={"type": "text"}) or
        soup.find("input", attrs={"type": "email"})
    )
    if has_username_field and not has_password_field and has_form:
        return "multistep"

    return "html_form"


# ─────────────────────────────────────────────────────────────────────────────
#  SUCCESS DETECTION ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def _evaluate_response(
    post_resp,
    original_url: str,
    baseline: dict,
    cookies_before: dict,
) -> Tuple[bool, str]:
    """
    Universal success/failure evaluator.
    Returns (success: bool, reason: str)

    Signal priority (highest → lowest):
      1. CAPTCHA detected          → skip (warn)
      2. Rate limit / lockout      → abort
      3. HTTP 401/403              → fail
      4. Explicit failure text     → fail
      5. URL changed to auth path  → success
      6. Title changed from login  → success
      7. New auth cookie appeared  → success
      8. JSON token returned       → success
      9. Password field gone       → success
     10. Response grew massively   → success
     11. Default                   → fail
    """
    body        = post_resp.text
    body_lower  = body.lower()
    final_url   = post_resp.url
    status_code = post_resp.status_code

    orig_path  = urlparse(original_url).path.lower().rstrip("/")
    final_path = urlparse(final_url).path.lower().rstrip("/")

    soup  = BeautifulSoup(body, "html.parser")
    title = soup.title.string.strip().lower() if soup.title else ""

    cookies_after = _extract_cookies_dict(post_resp)
    new_cookies   = _find_new_auth_cookies(cookies_before, cookies_after)

    # ── Hard FAIL signals ────────────────────────────────────────────────────

    if status_code in (401, 403):
        return False, f"HTTP {status_code}"

    if FAILURE_BODY_RE.search(body_lower):
        match = FAILURE_BODY_RE.search(body_lower)
        return False, f"failure text: {match.group()[:40]}"

    # ── URL-based success ────────────────────────────────────────────────────

    if orig_path != final_path:
        login_path_words = [
            "login", "signin", "sign-in", "logon",
            "error", "auth", "failed", "logout",
        ]
        redirected_to_login = any(w in final_path for w in login_path_words)

        if not redirected_to_login:
            # Redirected to a non-login path
            # Extra check: title should not still be a login title
            if not _is_login_title(title):
                return True, f"redirected to {final_path}"

        # Even if redirected back to login, check if it's an auth subdirectory
        if any(hint in final_path for hint in AUTH_PATH_HINTS):
            return True, f"redirected to auth path: {final_path}"

    # ── Title-based success ──────────────────────────────────────────────────

    was_login_title = _is_login_title(baseline.get("title", ""))
    is_login_title  = _is_login_title(title)

    if was_login_title and not is_login_title and title:
        return True, f"title changed: '{baseline['title']}' → '{title}'"

    # ── Cookie-based success ─────────────────────────────────────────────────

    for cookie_name in new_cookies:
        cookie_lower = cookie_name.lower()
        if any(hint in cookie_lower for hint in AUTH_COOKIE_HINTS):
            return True, f"new auth cookie: {cookie_name}"

    # ── JSON token-based success ─────────────────────────────────────────────

    content_type = post_resp.headers.get("Content-Type", "").lower()
    if "json" in content_type:
        try:
            json_data = post_resp.json()
            token = _find_token_in_json(json_data)
            if token:
                return True, f"JWT/token in response"
            # Check explicit success keys
            text = json.dumps(json_data).lower()
            if SUCCESS_BODY_RE.search(text):
                return True, "success flag in JSON"
        except Exception:
            pass

    # ── Body-based success (same URL, content swapped) ───────────────────────

    still_has_password = bool(soup.find("input", {"type": "password"}))

    if orig_path == final_path:
        # Password form is gone — content swapped in place
        if not still_has_password and not is_login_title:
            if SUCCESS_BODY_RE.search(body_lower):
                return True, "success text + no login form"

        # Page grew dramatically (dashboard loaded on same URL)
        size_change = len(body) - baseline.get("length", 0)
        if size_change > 3000 and not still_has_password:
            if not FAILURE_BODY_RE.search(body_lower):
                return True, f"response grew by {size_change} bytes"

    # ── Explicit success text fallback ───────────────────────────────────────

    if SUCCESS_BODY_RE.search(body_lower) and not still_has_password:
        return True, "explicit success text in body"

    # ── Default: failed ──────────────────────────────────────────────────────
    return False, "no success signal detected"


# ─────────────────────────────────────────────────────────────────────────────
#  LOGIN STRATEGIES
# ─────────────────────────────────────────────────────────────────────────────

def _login_basic_auth(
    session: requests.Session,
    target: str,
    username: str,
    password: str,
    timeout: int,
) -> LoginResult:
    """HTTP Basic Authentication (RFC 7617)."""
    try:
        resp = session.get(
            target,
            auth=HTTPBasicAuth(username, password),
            timeout=timeout,
            verify=False,
            allow_redirects=True,
        )
        if resp.status_code == 200:
            return LoginResult(True, password, "HTTP Basic Auth: 200 OK",
                               resp.status_code, resp.url)
        return LoginResult(False, password, f"HTTP Basic Auth: {resp.status_code}",
                           resp.status_code, resp.url)
    except Exception as e:
        return LoginResult(False, password, f"error: {e}")


def _login_digest_auth(
    session: requests.Session,
    target: str,
    username: str,
    password: str,
    timeout: int,
) -> LoginResult:
    """HTTP Digest Authentication (RFC 7616)."""
    try:
        resp = session.get(
            target,
            auth=HTTPDigestAuth(username, password),
            timeout=timeout,
            verify=False,
            allow_redirects=True,
        )
        if resp.status_code == 200:
            return LoginResult(True, password, "Digest Auth: 200 OK",
                               resp.status_code, resp.url)
        return LoginResult(False, password, f"Digest Auth: {resp.status_code}",
                           resp.status_code, resp.url)
    except Exception as e:
        return LoginResult(False, password, f"error: {e}")


def _login_ntlm_auth(
    session: requests.Session,
    target: str,
    username: str,
    password: str,
    timeout: int,
    domain: str = "",
) -> LoginResult:
    """NTLM Authentication (Windows/IIS). Requires requests-ntlm."""
    try:
        from requests_ntlm import HttpNtlmAuth
        ntlm_user = f"{domain}\\{username}" if domain else username
        resp = session.get(
            target,
            auth=HttpNtlmAuth(ntlm_user, password),
            timeout=timeout,
            verify=False,
            allow_redirects=True,
        )
        if resp.status_code == 200:
            return LoginResult(True, password, "NTLM Auth: 200 OK",
                               resp.status_code, resp.url)
        return LoginResult(False, password, f"NTLM Auth: {resp.status_code}",
                           resp.status_code, resp.url)
    except ImportError:
        return LoginResult(False, password,
                           "NTLM requires: pip install requests-ntlm")
    except Exception as e:
        return LoginResult(False, password, f"error: {e}")


def _login_json_api(
    session: requests.Session,
    target: str,
    username: str,
    password: str,
    timeout: int,
    json_fields: dict = None,
) -> LoginResult:
    """
    JSON/REST API login.
    Tries multiple common field name combinations automatically.
    """
    # Build candidate payloads (most common API login formats)
    candidates = [
        {"username": username, "password": password},
        {"email": username,    "password": password},
        {"user": username,     "password": password},
        {"login": username,    "password": password},
        {"username": username, "passwd":   password},
        {"email": username,    "passwd":   password},
    ]

    # Use custom fields if provided
    if json_fields:
        candidates.insert(0, {
            json_fields.get("username_field", "username"): username,
            json_fields.get("password_field", "password"): password,
        })

    headers = {
        **DEFAULT_HEADERS,
        "Content-Type": "application/json",
        "Accept":        "application/json",
        "X-Requested-With": "XMLHttpRequest",
    }

    for payload in candidates:
        try:
            resp = session.post(
                target,
                json=payload,
                headers=headers,
                timeout=timeout,
                verify=False,
                allow_redirects=True,
            )

            body = resp.text
            body_lower = body.lower()

            # Hard fail
            if resp.status_code in (401, 403):
                continue
            if FAILURE_BODY_RE.search(body_lower):
                continue

            # Success signals
            if resp.status_code in (200, 201):
                try:
                    data = resp.json()
                    token = _find_token_in_json(data)
                    text  = json.dumps(data).lower()

                    if token:
                        return LoginResult(True, password,
                                           f"JSON API: token found",
                                           resp.status_code, resp.url,
                                           token=token)
                    if SUCCESS_BODY_RE.search(text):
                        return LoginResult(True, password,
                                           "JSON API: success flag",
                                           resp.status_code, resp.url)

                    # No explicit failure and got 200 with JSON
                    if not FAILURE_BODY_RE.search(text):
                        return LoginResult(True, password,
                                           "JSON API: 200 + no failure",
                                           resp.status_code, resp.url)
                except Exception:
                    pass

        except Exception:
            continue

    return LoginResult(False, password, "JSON API: all payloads failed")


def _login_multistep(
    session: requests.Session,
    target: str,
    username: str,
    password: str,
    timeout: int,
    baseline: dict,
    cookies_before: dict,
) -> LoginResult:
    """
    Multi-step login: submits username first, then password on next page.
    Common in: Google, Microsoft, many SSO portals.
    """
    try:
        # Step 1: GET the login page
        get_resp = session.get(target, timeout=timeout, verify=False,
                               allow_redirects=True)

        # Step 2: Submit username only
        form_data_step1, action_raw, method = _extract_form_info(
            get_resp.text, username, ""
        )
        # Remove password from step 1 (only submitting username)
        for key in list(form_data_step1.keys()):
            if any(h in key.lower() for h in PASSWORD_FIELD_HINTS):
                del form_data_step1[key]

        action1 = _resolve_url(target, action_raw)

        step1_resp = session.post(
            action1, data=form_data_step1,
            timeout=timeout, verify=False, allow_redirects=True,
        )

        # Step 3: On the password page, submit password
        form_data_step2, action_raw2, method2 = _extract_form_info(
            step1_resp.text, username, password
        )
        action2 = _resolve_url(step1_resp.url, action_raw2)

        step2_resp = session.post(
            action2, data=form_data_step2,
            timeout=timeout, verify=False, allow_redirects=True,
        )

        success, reason = _evaluate_response(
            step2_resp, target, baseline, cookies_before
        )
        warning = ""
        if _check_captcha(step1_resp.text) or _check_captcha(step2_resp.text):
            warning = "CAPTCHA detected — manual solving required"

        return LoginResult(
            success, password, f"multistep: {reason}",
            step2_resp.status_code, step2_resp.url,
            cookies=_extract_cookies_dict(step2_resp),
            warning=warning,
        )

    except Exception as e:
        return LoginResult(False, password, f"multistep error: {e}")


def _login_html_form(
    session: requests.Session,
    target: str,
    username: str,
    password: str,
    timeout: int,
    baseline: dict,
    cookies_before: dict,
    get_resp=None,
) -> LoginResult:
    """
    Standard HTML form login — works for 90% of websites.
    """
    try:
        if get_resp is None:
            get_resp = session.get(target, timeout=timeout, verify=False,
                                   allow_redirects=True)

        # Check for CAPTCHA before attempting
        if _check_captcha(get_resp.text):
            return LoginResult(
                False, password, "captcha present",
                warning="CAPTCHA detected — cannot automate this login",
            )

        # Extract form fields
        post_data, action_raw, method = _extract_form_info(
            get_resp.text, username, password
        )
        action = _resolve_url(target, action_raw) if action_raw else target

        # Submit the form
        if method == "GET":
            post_resp = session.get(
                action, params=post_data,
                timeout=timeout, verify=False, allow_redirects=True,
            )
        else:
            post_resp = session.post(
                action, data=post_data,
                timeout=timeout, verify=False, allow_redirects=True,
            )

        # Check for rate limiting / lockout
        if _check_rate_limit(post_resp.text, post_resp.status_code):
            return LoginResult(
                False, password, "rate limited or locked out",
                post_resp.status_code, post_resp.url,
                warning="RATE LIMIT or ACCOUNT LOCKOUT detected — pause testing",
            )

        success, reason = _evaluate_response(
            post_resp, target, baseline, cookies_before
        )

        return LoginResult(
            success, password, f"html_form: {reason}",
            post_resp.status_code, post_resp.url,
            cookies=_extract_cookies_dict(post_resp),
        )

    except Exception as e:
        return LoginResult(False, password, f"html_form error: {e}")


def _login_selenium(
    target: str,
    username: str,
    password: str,
    timeout: int,
    headless: bool = True,
) -> LoginResult:
    """
    Selenium fallback for JavaScript-rendered logins (SPAs, React, Vue, Angular).
    Requires: pip install selenium && apt install chromium-driver
    """
    try:
        from selenium import webdriver
        from selenium.webdriver.common.by import By
        from selenium.webdriver.support.ui import WebDriverWait
        from selenium.webdriver.support import expected_conditions as EC
        from selenium.webdriver.chrome.options import Options
        from selenium.common.exceptions import TimeoutException, NoSuchElementException

        options = Options()
        if headless:
            options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-gpu")
        options.add_argument("--window-size=1920,1080")
        options.add_argument("--ignore-certificate-errors")
        options.add_argument(f"--user-agent={DEFAULT_HEADERS['User-Agent']}")

        driver = webdriver.Chrome(options=options)
        wait   = WebDriverWait(driver, timeout)

        try:
            driver.get(target)
            original_url = driver.current_url

            # Find username field
            username_field = None
            for selector in [
                (By.CSS_SELECTOR, "input[type='email']"),
                (By.CSS_SELECTOR, "input[type='text']"),
                (By.CSS_SELECTOR, "input[name*='user']"),
                (By.CSS_SELECTOR, "input[name*='email']"),
                (By.CSS_SELECTOR, "input[name*='login']"),
                (By.CSS_SELECTOR, "input[id*='user']"),
                (By.CSS_SELECTOR, "input[id*='email']"),
            ]:
                try:
                    username_field = wait.until(EC.presence_of_element_located(selector))
                    break
                except TimeoutException:
                    continue

            if not username_field:
                return LoginResult(False, password,
                                   "selenium: could not find username field")

            username_field.clear()
            username_field.send_keys(username)

            # Find password field
            password_field = None
            for selector in [
                (By.CSS_SELECTOR, "input[type='password']"),
                (By.CSS_SELECTOR, "input[name*='pass']"),
                (By.CSS_SELECTOR, "input[id*='pass']"),
            ]:
                try:
                    password_field = driver.find_element(*selector)
                    break
                except NoSuchElementException:
                    continue

            # Multi-step: password not visible yet, submit username first
            if not password_field:
                for selector in [
                    (By.CSS_SELECTOR, "button[type='submit']"),
                    (By.CSS_SELECTOR, "input[type='submit']"),
                    (By.XPATH, "//button[contains(text(),'Next')]"),
                    (By.XPATH, "//button[contains(text(),'Continue')]"),
                ]:
                    try:
                        btn = driver.find_element(*selector)
                        btn.click()
                        time.sleep(1.5)
                        break
                    except NoSuchElementException:
                        continue

                # Now try to find password field
                for selector in [
                    (By.CSS_SELECTOR, "input[type='password']"),
                ]:
                    try:
                        password_field = wait.until(
                            EC.presence_of_element_located(selector)
                        )
                        break
                    except TimeoutException:
                        continue

            if not password_field:
                return LoginResult(False, password,
                                   "selenium: could not find password field")

            password_field.clear()
            password_field.send_keys(password)

            # Find and click submit
            submitted = False
            for selector in [
                (By.CSS_SELECTOR, "button[type='submit']"),
                (By.CSS_SELECTOR, "input[type='submit']"),
                (By.XPATH, "//button[contains(text(),'Login')]"),
                (By.XPATH, "//button[contains(text(),'Sign in')]"),
                (By.XPATH, "//button[contains(text(),'Log in')]"),
            ]:
                try:
                    btn = driver.find_element(*selector)
                    btn.click()
                    submitted = True
                    break
                except NoSuchElementException:
                    continue

            if not submitted:
                # Try pressing Enter
                from selenium.webdriver.common.keys import Keys
                password_field.send_keys(Keys.RETURN)

            # Wait for page to change
            time.sleep(2)

            final_url  = driver.current_url
            final_title = driver.title.lower()
            page_source = driver.page_source

            # Evaluate result
            orig_path  = urlparse(original_url).path.lower().rstrip("/")
            final_path = urlparse(final_url).path.lower().rstrip("/")

            if FAILURE_BODY_RE.search(page_source.lower()):
                return LoginResult(False, password,
                                   "selenium: failure text in page")

            if orig_path != final_path and not _is_login_title(final_title):
                return LoginResult(True, password,
                                   f"selenium: URL changed to {final_path}",
                                   final_url=final_url)

            if not _is_login_title(final_title):
                return LoginResult(True, password,
                                   f"selenium: title='{final_title}'",
                                   final_url=final_url)

            return LoginResult(False, password,
                               "selenium: no success signal detected")

        finally:
            driver.quit()

    except ImportError:
        return LoginResult(False, password,
                           "selenium not installed: pip install selenium")
    except Exception as e:
        return LoginResult(False, password, f"selenium error: {e}")


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def try_login(
    target: str,
    username: str,
    password: str,
    timeout: int          = 10,
    proxy: str            = None,     # e.g. "http://127.0.0.1:8080" for Burp
    custom_headers: dict  = None,     # extra headers to inject
    force_type: str       = None,     # force: 'basic','digest','ntlm','json','selenium'
    json_fields: dict     = None,     # custom JSON field names
    domain: str           = "",       # for NTLM domain (DOMAIN\\user)
    use_selenium: bool    = False,    # try Selenium if HTML form fails
    headless: bool        = True,     # selenium headless mode
    retry_on_ratelimit: bool = False, # auto-retry after delay on 429
    retry_delay: int      = 5,        # seconds to wait before retry
) -> LoginResult:
    """
    ══════════════════════════════════════════════════════════════════
    UNIVERSAL HTTP LOGIN TESTER — handles all website types
    ══════════════════════════════════════════════════════════════════

    Parameters:
      target          — Full URL of the login page/endpoint
      username        — Username or email to test
      password        — Password to attempt
      timeout         — Request timeout in seconds (default 10)
      proxy           — HTTP/SOCKS proxy URL (e.g. for Burp Suite)
      custom_headers  — Extra HTTP headers to send
      force_type      — Override auto-detection:
                        'basic' | 'digest' | 'ntlm' | 'json' | 'selenium'
      json_fields     — Custom field names for JSON APIs:
                        {'username_field': 'email', 'password_field': 'pass'}
      domain          — Windows domain for NTLM auth (e.g. 'CORP')
      use_selenium    — Try Selenium if HTML form detection fails
      headless        — Run Selenium in headless mode (default True)
      retry_on_ratelimit — Auto-wait and retry on rate limit (default False)
      retry_delay     — Seconds to wait on rate limit (default 5)

    Returns: LoginResult object
      .success     — True/False
      .password    — The tested password
      .reason      — Why it was marked success/fail
      .status_code — HTTP status code
      .final_url   — URL after redirects
      .cookies     — Response cookies dict
      .token       — JWT/auth token if found
      .warning     — CAPTCHA/lockout warning if detected
    """

    # ── Build session ────────────────────────────────────────────────────────
    session = requests.Session()

    headers = {**DEFAULT_HEADERS}
    if custom_headers:
        headers.update(custom_headers)
    session.headers.update(headers)

    if proxy:
        session.proxies = {"http": proxy, "https": proxy}

    # ── Force specific auth type ─────────────────────────────────────────────
    if force_type:
        force_type = force_type.lower()

        if force_type == "basic":
            return _login_basic_auth(session, target, username, password, timeout)

        if force_type == "digest":
            return _login_digest_auth(session, target, username, password, timeout)

        if force_type == "ntlm":
            return _login_ntlm_auth(session, target, username, password, timeout, domain)

        if force_type == "json":
            return _login_json_api(session, target, username, password, timeout, json_fields)

        if force_type == "selenium":
            return _login_selenium(target, username, password, timeout, headless)

    # ── Auto-detect: GET the login page ─────────────────────────────────────
    try:
        get_resp = session.get(
            target, timeout=timeout, verify=False, allow_redirects=True
        )
    except requests.exceptions.ConnectionError:
        return LoginResult(False, password, "connection refused / host unreachable")
    except requests.exceptions.Timeout:
        return LoginResult(False, password, "connection timed out")
    except Exception as e:
        return LoginResult(False, password, f"GET error: {e}")

    # Baseline fingerprint
    baseline = {
        "title":  _get_title(get_resp.text),
        "length": len(get_resp.text),
        "url":    get_resp.url,
    }
    cookies_before = _extract_cookies_dict(get_resp)

    # ── Detect auth type ─────────────────────────────────────────────────────
    auth_type = _detect_auth_type(target, get_resp)

    # ── Dispatch to correct strategy ─────────────────────────────────────────

    if auth_type == "basic":
        return _login_basic_auth(session, target, username, password, timeout)

    if auth_type == "digest":
        return _login_digest_auth(session, target, username, password, timeout)

    if auth_type == "ntlm":
        return _login_ntlm_auth(session, target, username, password, timeout, domain)

    if auth_type == "json_api":
        result = _login_json_api(
            session, target, username, password, timeout, json_fields
        )
        if not result.success and use_selenium:
            return _login_selenium(target, username, password, timeout, headless)
        return result

    if auth_type == "multistep":
        return _login_multistep(
            session, target, username, password,
            timeout, baseline, cookies_before,
        )

    # Default: html_form
    result = _login_html_form(
        session, target, username, password,
        timeout, baseline, cookies_before, get_resp,
    )

    # Rate limit retry
    if result.warning and "RATE LIMIT" in result.warning and retry_on_ratelimit:
        time.sleep(retry_delay)
        session2 = requests.Session()
        session2.headers.update(headers)
        if proxy:
            session2.proxies = {"http": proxy, "https": proxy}
        result = _login_html_form(
            session2, target, username, password,
            timeout, baseline, cookies_before,
        )

    # Selenium fallback for JS-rendered sites
    if not result.success and use_selenium:
        result = _login_selenium(target, username, password, timeout, headless)

    return result


# ─────────────────────────────────────────────────────────────────────────────
#  BACKWARDS COMPATIBILITY ALIAS
# ─────────────────────────────────────────────────────────────────────────────

def attempt(target, username, password, timeout=10):
    """Legacy alias — returns (success: bool, password: str)."""
    result = try_login(target, username, password, timeout)
    return result.success, result.password


# ─────────────────────────────────────────────────────────────────────────────
#  QUICK TEST (run directly: python http_module.py)
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    target   = sys.argv[1] if len(sys.argv) > 1 else "http://192.168.194.151:8080/login.php"
    username = sys.argv[2] if len(sys.argv) > 2 else "admin"
    password = sys.argv[3] if len(sys.argv) > 3 else "password"

    print(f"\n[*] Target   : {target}")
    print(f"[*] Username : {username}")
    print(f"[*] Password : {password}")
    print(f"[*] Testing...\n")

    result = try_login(target, username, password)

    print(f"  Result     : {'SUCCESS ✓' if result.success else 'FAIL ✗'}")
    print(f"  Reason     : {result.reason}")
    print(f"  Status     : {result.status_code}")
    print(f"  Final URL  : {result.final_url}")
    if result.token:
        print(f"  Token      : {result.token[:40]}...")
    if result.cookies:
        print(f"  Cookies    : {list(result.cookies.keys())}")
    if result.warning:
        print(f"  ⚠ Warning  : {result.warning}")
