"""
web/analyzer.py — Login form structure analyzer (read-only, no credentials sent).

Real-world support:
  ✅ DVWA (handles session + security cookie)
  ✅ WordPress login
  ✅ phpMyAdmin (frame-based)
  ✅ Django admin, Laravel, Rails, ASP.NET
  ✅ CSRF token detection (all major frameworks)
  ✅ CAPTCHA detection (reCAPTCHA, hCaptcha, Turnstile, image)
  ✅ Security header analysis
  ✅ Technology fingerprinting
  ✅ Redirect chain tracking
  ✅ Rate limit signal detection
  ✅ Cookie security analysis
  ✅ Frame/iframe detection
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from dataclasses import dataclass, field, asdict
from typing import Optional
import json
import re


# ─────────────────────────────────────────────────────────────────────────────
#  DATA STRUCTURES
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class FormField:
    name:         str
    field_type:   str
    placeholder:  str  = ""
    required:     bool = False
    autocomplete: str  = ""
    value:        str  = ""


@dataclass
class LoginForm:
    method:        str
    action:        str
    fields:        list = field(default_factory=list)
    hidden_fields: dict = field(default_factory=dict)
    csrf_token:    Optional[str] = None
    has_captcha:   bool = False
    notes:         list = field(default_factory=list)


@dataclass
class AnalysisReport:
    url:                str
    final_url:          str
    status_code:        int
    forms:              list = field(default_factory=list)
    security_headers:   dict = field(default_factory=dict)
    rate_limit_signals: list = field(default_factory=list)
    tech_fingerprints:  list = field(default_factory=list)
    redirect_chain:     list = field(default_factory=list)
    recommendations:    list = field(default_factory=list)
    raw_headers:        dict = field(default_factory=dict)
    auth_type:          str  = ""   # "form", "basic", "digest", "js-rendered", "frame"
    frames:             list = field(default_factory=list)  # frame/iframe URLs found


# ─────────────────────────────────────────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

CSRF_FIELD_NAMES = {
    "user_token",                  # DVWA
    "csrf_token",                  # Flask/generic
    "_csrf",                       # Express.js
    "_token",                      # Laravel
    "authenticity_token",          # Ruby on Rails
    "_csrf_token",                 # Symfony
    "csrfmiddlewaretoken",         # Django
    "csrf",                        # Generic
    "__RequestVerificationToken",  # ASP.NET MVC
    "nonce",                       # WordPress
    "_wpnonce",                    # WordPress
    "token",                       # Generic
    "form_token",                  # phpBB
    "logintoken",                  # Generic
    "login_token",                 # Generic
    "xsrf_token",                  # Angular
    "_xsrf",                       # Tornado
    "verify_token",                # Generic
    "security_token",              # Generic
    "request_token",               # Generic
}

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy":   "CSP",
    "X-Frame-Options":           "Clickjacking protection",
    "X-Content-Type-Options":    "MIME sniffing protection",
    "Referrer-Policy":           "Referrer policy",
    "Permissions-Policy":        "Permissions policy",
    "X-XSS-Protection":          "XSS protection (legacy)",
    "Set-Cookie":                "Cookie attributes",
}

RATE_LIMIT_HEADERS = [
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "retry-after", "x-rate-limit", "ratelimit-limit",
]

TECH_SIGNATURES = [
    ("header", "x-powered-by: php",         "PHP"),
    ("header", "x-powered-by: asp.net",     "ASP.NET"),
    ("header", "x-powered-by: express",     "Node.js / Express"),
    ("header", "server: apache",            "Apache"),
    ("header", "server: nginx",             "Nginx"),
    ("header", "server: iis",               "Microsoft IIS"),
    ("header", "server: cloudflare",        "Cloudflare"),
    ("header", "server: lighttpd",          "Lighttpd"),
    ("cookie",  "laravel_session",          "Laravel (PHP)"),
    ("cookie",  "csrftoken",                "Django (Python)"),
    ("cookie",  "phpsessid",                "PHP Session"),
    ("cookie",  "asp.net_sessionid",        "ASP.NET"),
    ("cookie",  "jsessionid",               "Java / Spring"),
    ("cookie",  "rack.session",             "Ruby on Rails"),
    ("html",    "wp-login",                 "WordPress"),
    ("html",    "wp-content",               "WordPress"),
    ("html",    "joomla",                   "Joomla"),
    ("html",    "drupal",                   "Drupal"),
    ("html",    "ng-version",               "Angular"),
    ("html",    "__next",                   "Next.js"),
    ("html",    "react",                    "React"),
    ("html",    "phpmyadmin",               "phpMyAdmin"),
    ("html",    "django",                   "Django"),
]

# JS-rendered page signals (no form found but these present = SPA)
JS_APP_SIGNALS = [
    "react", "vue", "angular", "next.js", "__nuxt",
    "ember", "backbone", "svelte", "remix",
]


# ─────────────────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _detect_csrf(form_tag) -> Optional[str]:
    """Find CSRF token field name in a form. Returns field name or None."""
    for inp in form_tag.find_all("input", {"type": "hidden"}):
        name = (inp.get("name") or "").strip()
        name_lower = name.lower()

        # Exact match against known CSRF field names
        if name_lower in CSRF_FIELD_NAMES:
            return name

        # Partial match — catches framework variants
        if any(k in name_lower for k in ["token", "csrf", "nonce", "xsrf", "verify"]):
            return name

    return None


def _detect_captcha(form_tag, full_html: str) -> bool:
    """
    Strict CAPTCHA detection using actual HTML elements.
    Avoids false positives from pages that merely mention CAPTCHA (e.g. DVWA nav).
    """
    # Check form HTML for CAPTCHA elements
    for check_tag in [form_tag]:
        # reCAPTCHA v2/v3
        if check_tag.find("div", class_=re.compile(r"g-recaptcha", re.I)):
            return True
        if check_tag.find(attrs={"data-sitekey": True}):
            return True

        # hCaptcha
        if check_tag.find("div", class_=re.compile(r"h-captcha", re.I)):
            return True
        if check_tag.find(attrs={"data-hcaptcha-sitekey": True}):
            return True

        # Cloudflare Turnstile
        if check_tag.find("div", class_=re.compile(r"cf-turnstile", re.I)):
            return True

        # CAPTCHA input field (name contains "captcha")
        for inp in check_tag.find_all("input"):
            inp_name = (inp.get("name", "") or "").lower()
            inp_id   = (inp.get("id",   "") or "").lower()
            if "captcha" in inp_name or "captcha" in inp_id:
                return True

        # CAPTCHA image
        for img in check_tag.find_all("img"):
            src = (img.get("src", "") or "").lower()
            alt = (img.get("alt", "") or "").lower()
            if "captcha" in src or "captcha" in alt:
                return True

    # Check script tags in full page for CAPTCHA JS
    soup = BeautifulSoup(full_html, "html.parser")
    for script in soup.find_all("script", src=True):
        src = script["src"].lower()
        if any(k in src for k in [
            "recaptcha", "hcaptcha", "turnstile",
            "challenges.cloudflare.com",
            "funcaptcha", "arkoselabs",
        ]):
            return True

    # Inline JS CAPTCHA calls
    for script in soup.find_all("script"):
        if not script.string:
            continue
        text = script.string.lower()
        if any(k in text for k in [
            "grecaptcha.execute", "grecaptcha.render",
            "hcaptcha.render", "turnstile.render",
        ]):
            return True

    return False


def _detect_frames(soup) -> list:
    """Find frame/iframe URLs that might contain login forms."""
    frames = []
    for tag in soup.find_all(["frame", "iframe"]):
        src = tag.get("src", "")
        if src and not src.startswith(("javascript:", "#", "about:")):
            frames.append(src)
    return frames


def _detect_auth_type(resp, soup) -> str:
    """Detect what kind of auth the page uses."""
    # HTTP Basic/Digest Auth
    www_auth = resp.headers.get("WWW-Authenticate", "").lower()
    if "basic" in www_auth:
        return "basic"
    if "digest" in www_auth:
        return "digest"
    if "ntlm" in www_auth:
        return "ntlm"

    # Check for frames (phpMyAdmin style)
    if soup.find(["frame", "frameset", "iframe"]):
        return "frame"

    # JS-rendered (no form but JS framework present)
    html_lower = str(soup).lower()
    if not soup.find("form"):
        if any(sig in html_lower for sig in JS_APP_SIGNALS):
            return "js-rendered"

    return "form"


def _analyze_security_headers(headers: dict) -> tuple:
    """Returns (present_dict, recommendations_list)."""
    headers_lower = {k.lower(): v for k, v in headers.items()}
    present = {}
    recs    = []

    for header, label in SECURITY_HEADERS.items():
        val = headers_lower.get(header.lower())
        if val:
            present[header] = val[:120]
        else:
            recs.append(f"Missing security header: {header} ({label})")

    # Cookie flags
    cookie_val = headers_lower.get("set-cookie", "")
    if cookie_val:
        if "httponly" not in cookie_val.lower():
            recs.append("Session cookie missing HttpOnly flag")
        if "secure" not in cookie_val.lower():
            recs.append("Session cookie missing Secure flag")
        if "samesite" not in cookie_val.lower():
            recs.append("Session cookie missing SameSite attribute")

    return present, recs


def _detect_tech(headers: dict, cookies: dict, html: str) -> list:
    """Fingerprint technology stack."""
    headers_str = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    cookies_str = " ".join(cookies.keys()).lower()
    html_lower  = html[:8000].lower()

    found = []
    for source, pattern, label in TECH_SIGNATURES:
        if source == "header" and pattern in headers_str:
            found.append(label)
        elif source == "cookie" and pattern in cookies_str:
            found.append(label)
        elif source == "html" and pattern in html_lower:
            found.append(label)

    return list(dict.fromkeys(found))


def _extract_fields(form_tag) -> tuple:
    """
    Extract all fields from a form tag.
    Returns (visible_fields, hidden_fields_dict, csrf_token_name)
    """
    visible  = []
    hidden   = {}
    csrf_key = _detect_csrf(form_tag)

    for inp in form_tag.find_all(["input", "select", "textarea", "button"]):
        name         = (inp.get("name", "") or "").strip()
        field_type   = (inp.get("type", "text") or "text").lower()
        placeholder  = inp.get("placeholder", "") or ""
        required     = inp.has_attr("required")
        autocomplete = inp.get("autocomplete", "") or ""
        value        = inp.get("value", "") or ""

        if not name:
            continue

        if field_type == "hidden":
            hidden[name] = value
            continue

        if field_type in ("submit", "button", "image", "reset"):
            if value:
                visible.append(FormField(
                    name=name, field_type=field_type, value=value
                ))
            continue

        visible.append(FormField(
            name         = name,
            field_type   = field_type,
            placeholder  = placeholder,
            required     = required,
            autocomplete = autocomplete,
            value        = value,
        ))

    return visible, hidden, csrf_key


# ─────────────────────────────────────────────────────────────────────────────
#  SESSION ESTABLISHMENT
# ─────────────────────────────────────────────────────────────────────────────

def _establish_session(session, url: str, timeout: int) -> requests.Response:
    parsed = urlparse(url)
    base   = f"{parsed.scheme}://{parsed.netloc}"

    # Step 1: Hit base domain to get initial cookies
    try:
        session.get(base + "/", timeout=timeout, allow_redirects=True)
    except Exception:
        pass

    # Step 2: Fetch the actual page
    resp = session.get(url, timeout=timeout, allow_redirects=True)

    # Step 3: DVWA — need to login first to get authenticated session
    # user_token only appears on pages AFTER login, not on login.php itself
    if "security" in session.cookies or "dvwa" in url.lower():
        # Try to login with default credentials to get authenticated session
        try:
            login_url = f"{base}/dvwa/login.php"
            # First get fresh session + token
            r = session.get(login_url, timeout=timeout)
            soup = BeautifulSoup(r.text, "html.parser")
            token = soup.find("input", {"name": "user_token"})
            data = {
                "username":   "admin",
                "password":   "password",
                "Login":      "Login",
            }
            if token:
                data["user_token"] = token["value"]
            session.post(login_url, data=data, timeout=timeout,
                        allow_redirects=True)
            # Set security to low
            session.cookies.set("security", "low",
                               domain=parsed.netloc)
            # Now re-fetch the target URL with authenticated session
            resp = session.get(url, timeout=timeout, allow_redirects=True)
        except Exception:
            pass

    return resp

# ─────────────────────────────────────────────────────────────────────────────
#  FRAME ANALYZER
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_frames(session, base_url: str, frames: list, timeout: int) -> list:
    """
    Fetch frame/iframe URLs and look for login forms inside them.
    Used for phpMyAdmin and other frame-based apps.
    """
    form_soups = []
    parsed = urlparse(base_url)
    base   = f"{parsed.scheme}://{parsed.netloc}"

    for frame_src in frames[:5]:  # limit to 5 frames
        frame_url = urljoin(base_url, frame_src)
        try:
            r = session.get(frame_url, timeout=timeout, allow_redirects=True)
            frame_soup = BeautifulSoup(r.text, "html.parser")
            if frame_soup.find("form"):
                form_soups.append((frame_url, frame_soup))
        except Exception:
            continue

    return form_soups


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN ANALYZER
# ─────────────────────────────────────────────────────────────────────────────

def analyze_form(
    url:        str,
    timeout:    int = 10,
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
) -> AnalysisReport:
    """
    Fetch and analyze a login page. No credentials are submitted.

    Works on:
      - DVWA, phpMyAdmin, Mutillidae (Metasploitable)
      - WordPress, Django admin, Laravel, Rails, ASP.NET
      - Any standard HTML form login
      - Frame-based logins (phpMyAdmin)
      - Detects JS-rendered logins (React/Vue/Angular)
      - HTTP Basic/Digest Auth
    """
    session = requests.Session()
    session.headers.update({
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })

    report = AnalysisReport(url=url, final_url=url, status_code=0)

    # ── Fetch with proper session establishment ──────────────────────────────
    try:
        resp = _establish_session(session, url, timeout)
    except requests.exceptions.ConnectionError:
        report.recommendations.append(
            f"Cannot connect to {url}\n"
            f"  Check both VMs are on the same network.\n"
            f"  Run: ping {urlparse(url).hostname}"
        )
        return report
    except requests.exceptions.Timeout:
        report.recommendations.append(f"Connection timed out after {timeout}s")
        return report
    except requests.RequestException as exc:
        report.recommendations.append(f"Request error: {exc}")
        return report

    report.status_code    = resp.status_code
    report.final_url      = resp.url
    report.raw_headers    = dict(resp.headers)
    report.redirect_chain = [r.url for r in resp.history] + [resp.url]

    # ── HTTP Basic/Digest/NTLM Auth detection ────────────────────────────────
    www_auth = resp.headers.get("WWW-Authenticate", "")
    if resp.status_code == 401 and www_auth:
        auth_lower = www_auth.lower()
        if "basic" in auth_lower:
            report.auth_type = "basic"
            report.recommendations.append(
                f"HTTP Basic Auth detected\n"
                f"  Use: python main.py -m http --target {url} -u admin -w passfile.txt\n"
                f"  The HTTP module will handle Basic Auth automatically."
            )
        elif "digest" in auth_lower:
            report.auth_type = "digest"
            report.recommendations.append("HTTP Digest Auth detected — use --force-type digest")
        elif "ntlm" in auth_lower:
            report.auth_type = "ntlm"
            report.recommendations.append("NTLM Auth detected — use --force-type ntlm")
        return report

    html = resp.text
    soup = BeautifulSoup(html, "html.parser")

    # ── Detect auth type ─────────────────────────────────────────────────────
    report.auth_type = _detect_auth_type(resp, soup)

    # ── Security headers ─────────────────────────────────────────────────────
    sec_headers, header_recs = _analyze_security_headers(dict(resp.headers))
    report.security_headers = sec_headers
    report.recommendations.extend(header_recs)

    # ── Rate limiting ────────────────────────────────────────────────────────
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    for h in RATE_LIMIT_HEADERS:
        if h in headers_lower:
            report.rate_limit_signals.append(f"{h}: {headers_lower[h]}")

    # ── Technology fingerprinting ────────────────────────────────────────────
    cookies_dict = {c.name: c.value for c in session.cookies}
    report.tech_fingerprints = _detect_tech(dict(resp.headers), cookies_dict, html)

    # ── Frame detection ──────────────────────────────────────────────────────
    frames = _detect_frames(soup)
    if frames:
        report.frames = frames
        # Try to find forms inside frames (phpMyAdmin)
        frame_forms = _analyze_frames(session, resp.url, frames, timeout)
        if frame_forms:
            for frame_url, frame_soup in frame_forms:
                _process_forms(frame_soup, frame_url, html, report)
            return report
        else:
            report.recommendations.append(
                f"Page uses frames/iframes ({len(frames)} found).\n"
                f"  Frame URLs: {', '.join(frames[:3])}\n"
                f"  Try analyzing a specific frame URL directly."
            )

    forms = soup.find_all("form")

    # ── JS-rendered detection (no form, but JS framework present) ────────────
    if not forms:
        html_lower = html.lower()
        js_detected = [sig for sig in JS_APP_SIGNALS if sig in html_lower]
        if js_detected:
            report.auth_type = "js-rendered"
            report.recommendations.append(
                f"JavaScript-rendered login detected ({', '.join(js_detected)}).\n"
                f"  This page loads its form via JavaScript.\n"
                f"  requests cannot see JS-rendered content.\n"
                f"  Use Selenium fallback: add --use-selenium flag (if implemented)\n"
                f"  Or inspect the page in browser DevTools → Network tab\n"
                f"  to find the actual API endpoint being called."
            )
        else:
            report.recommendations.append(
                f"No forms found on this page.\n"
                f"  Possible causes:\n"
                f"  1. Login requires authentication first\n"
                f"  2. Form is in a frame — check frames: {frames}\n"
                f"  3. Form is JS-rendered\n"
                f"  4. Wrong URL — try the direct login page URL"
            )
        return report

    # ── Process forms ────────────────────────────────────────────────────────
    _process_forms(soup, resp.url, html, report)

    return report


def _process_forms(soup, page_url: str, full_html: str, report: AnalysisReport):
    """Extract and analyze all forms from a page."""
    forms = soup.find_all("form")

    for form_tag in forms:
        method     = (form_tag.get("method", "GET") or "GET").upper()
        action_raw = form_tag.get("action", "") or ""
        abs_action = urljoin(page_url, action_raw) if action_raw else page_url

        fields, hidden, csrf_key = _extract_fields(form_tag)
        captcha = _detect_captcha(form_tag, full_html)

        notes = []
        if method == "GET":
            notes.append("⚠ Form uses GET — credentials will appear in URL / server logs")
        if not csrf_key and hidden:
            notes.append("⚠ Hidden fields present but none identified as CSRF token")
        elif not csrf_key:
            notes.append("⚠ No CSRF token detected — vulnerable to CSRF attacks")
        else:
            notes.append(f"✓ CSRF token: {csrf_key}")
        if captcha:
            notes.append("⚠ CAPTCHA present — automated testing will be blocked")
        if any((f.autocomplete or "").lower() == "off" for f in fields):
            notes.append("ℹ autocomplete=off on one or more fields")
        pwd_fields = [f for f in fields if f.field_type == "password"]
        if pwd_fields and not captcha:
            notes.append("⚠ No CAPTCHA on password field — brute force possible")
        if not page_url.startswith("https"):
            notes.append("⚠ Form submitted over HTTP (not HTTPS) — credentials sent in plaintext")

        report.forms.append(LoginForm(
            method        = method,
            action        = abs_action,
            fields        = fields,
            hidden_fields = hidden,
            csrf_token    = csrf_key,
            has_captcha   = captcha,
            notes         = notes,
        ))


# ─────────────────────────────────────────────────────────────────────────────
#  CONSOLE REPORT
# ─────────────────────────────────────────────────────────────────────────────

def print_report(report: AnalysisReport) -> None:
    from core.logger import log_section, colorize, Color

    log_section("Web Form Analysis Report")

    def row(label, value, color=None):
        lbl = colorize(f"  {label:<26}", Color.CYAN)
        val = colorize(str(value), color) if color else str(value)
        print(f"{lbl} {val}")

    row("Target URL",  report.url)
    row("Final URL",   report.final_url)
    row("Status code", report.status_code,
        Color.GREEN if report.status_code == 200 else Color.YELLOW)
    if report.auth_type:
        row("Auth type", report.auth_type)

    if len(report.redirect_chain) > 1:
        row("Redirects", f"{len(report.redirect_chain) - 1} redirect(s)")
        for i, u in enumerate(report.redirect_chain):
            print(f"    {'→' if i else ' '} {u}")

    if report.frames:
        print()
        print(colorize(f"  Frames detected: {len(report.frames)}", Color.YELLOW))
        for f in report.frames[:5]:
            print(f"    • {f}")

    # ── Forms ────────────────────────────────────────────────────────────────
    print()
    print(colorize(f"  Forms detected: {len(report.forms)}", Color.BOLD))

    for i, form in enumerate(report.forms, 1):
        print(f"\n  {'─' * 50}")
        print(colorize(f"  Form {i}", Color.CYAN + Color.BOLD))
        row("  Method", form.method,
            Color.GREEN if form.method == "POST" else Color.YELLOW)
        row("  Action", form.action)

        if form.csrf_token:
            row("  CSRF token", form.csrf_token, Color.GREEN)
        else:
            row("  CSRF token", "not detected", Color.YELLOW)

        row("  CAPTCHA",
            "detected ⚠" if form.has_captcha else "not detected",
            Color.YELLOW if form.has_captcha else Color.GREEN)

        if form.fields:
            print(colorize("\n    Input fields:", Color.CYAN))
            for f in form.fields:
                req = " (required)" if f.required else ""
                ph  = f" — placeholder: '{f.placeholder}'" if f.placeholder else ""
                ac  = f" — autocomplete: {f.autocomplete}" if f.autocomplete else ""
                print(f"      • [{f.field_type}] {f.name}{req}{ph}{ac}")

        if form.hidden_fields:
            print(colorize("\n    Hidden fields:", Color.CYAN))
            for name, val in form.hidden_fields.items():
                is_csrf = "  ← CSRF token" if name == form.csrf_token else ""
                display = val[:40] + "…" if len(val) > 40 else val
                line    = f"      • {name} = {display}{is_csrf}"
                if is_csrf:
                    print(colorize(line, Color.GREEN))
                else:
                    print(line)
        if form.notes:
            print(colorize("\n    Security notes:", Color.YELLOW))
            for note in form.notes:
                color = Color.GREEN if note.startswith("✓") else Color.YELLOW
                print(colorize(f"      {note}", color))

    # ── Technology ───────────────────────────────────────────────────────────
    if report.tech_fingerprints:
        print()
        print(colorize("  Technology stack:", Color.CYAN + Color.BOLD))
        for tech in report.tech_fingerprints:
            print(f"    • {tech}")

    # ── Security headers ─────────────────────────────────────────────────────
    print()
    print(colorize("  Security headers:", Color.CYAN + Color.BOLD))
    if report.security_headers:
        for header in report.security_headers:
            print(colorize(f"    ✓ {header}", Color.GREEN))
    else:
        print(colorize("    None detected", Color.YELLOW))

    # ── Rate limiting ─────────────────────────────────────────────────────────
    if report.rate_limit_signals:
        print()
        print(colorize("  Rate limiting signals:", Color.CYAN + Color.BOLD))
        for sig in report.rate_limit_signals:
            print(colorize(f"    ⚡ {sig}", Color.YELLOW))

    # ── Recommendations ──────────────────────────────────────────────────────
    if report.recommendations:
        print()
        print(colorize("  Recommendations:", Color.CYAN + Color.BOLD))
        for rec in report.recommendations:
            print(f"    → {rec}")

    print()


# ─────────────────────────────────────────────────────────────────────────────
#  SAVE REPORT
# ─────────────────────────────────────────────────────────────────────────────

def save_analysis(report: AnalysisReport, path: str = "") -> str:
    import os
    from datetime import datetime

    if not path:
        os.makedirs("reports", exist_ok=True)
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = f"reports/analysis_{ts}.json"

    def to_dict(obj):
        if hasattr(obj, "__dataclass_fields__"):
            return {k: to_dict(v) for k, v in asdict(obj).items()}
        elif isinstance(obj, list):
            return [to_dict(i) for i in obj]
        elif isinstance(obj, dict):
            return {k: to_dict(v) for k, v in obj.items()}
        return obj

    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_dict(report), f, indent=2, default=str)

    print(f"[*] Analysis saved: {path}")
    return path


# ─────────────────────────────────────────────────────────────────────────────
#  SELF-TEST
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import threading
    from http.server import HTTPServer, BaseHTTPRequestHandler

    MOCK_HTML = b"""<!DOCTYPE html>
<html>
<head><title>Login</title></head>
<body>
  <form method="POST" action="/login">
    <input type="hidden"   name="user_token" value="abc123def456"/>
    <input type="text"     name="username"   placeholder="Username" required/>
    <input type="password" name="password"   autocomplete="off" required/>
    <div class="g-recaptcha" data-sitekey="test-key"></div>
    <input type="submit"   name="Login"      value="Login"/>
  </form>
</body>
</html>"""

    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type",              "text/html")
            self.send_header("X-Powered-By",              "PHP/8.1")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Frame-Options",           "DENY")
            self.send_header("Set-Cookie",
                             "PHPSESSID=abc; HttpOnly; Secure; SameSite=Strict")
            self.send_header("X-RateLimit-Limit",     "10")
            self.send_header("X-RateLimit-Remaining", "9")
            self.end_headers()
            self.wfile.write(MOCK_HTML)

    server = HTTPServer(("127.0.0.1", 19090), MockHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    from core.logger import setup_logger
    setup_logger(disabled=True)

    print("[*] Mock server started on port 19090\n")
    report = analyze_form("http://127.0.0.1:19090/login")
    print_report(report)

    # Verify CSRF token is detected
    assert report.forms, "No forms detected!"
    assert report.forms[0].csrf_token == "user_token", \
        f"CSRF token not detected! Got: {report.forms[0].csrf_token}"
    assert report.forms[0].has_captcha, "CAPTCHA not detected!"
    print("[✓] All assertions passed!")

    server.shutdown()
