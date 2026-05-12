import warnings
warnings.filterwarnings("ignore", ".*TripleDES.*")
warnings.filterwarnings("ignore", ".*deprecated.*", category=DeprecationWarning)

"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         UNIVERSAL SSH TESTING MODULE — Lab / Authorized Use Only            ║
║                                                                              ║
║  Supports ALL real-world SSH authentication types:                           ║
║  ✅ Password authentication      (most common)                               ║
║  ✅ Keyboard-interactive          (older OpenSSH, Cisco, routers)            ║
║  ✅ Private key authentication    (RSA, ECDSA, Ed25519)                      ║
║  ✅ Legacy cipher support         (old routers, embedded devices)            ║
║  ✅ IPv6 targets                  (modern networks)                          ║
║  ✅ Custom ports                  (non-standard SSH ports)                   ║
║  ✅ Windows OpenSSH Server        (Win10/11 built-in SSH)                    ║
║  ✅ Network devices               (Cisco, MikroTik, Juniper)                 ║
║  ✅ Rate limit detection          (auto-backoff warning)                      ║
║  ✅ Account lockout detection     (stops testing on lockout)                  ║
║  ✅ Banner / MOTD handling        (silent acceptance)                        ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import sys as _sys
import os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import socket
import time
import logging as _logging
from pathlib import Path

try:
    import paramiko
    _logging.getLogger("paramiko").setLevel(_logging.CRITICAL)
    _PARAMIKO_OK = True

    # ── Force legacy cipher support globally (Metasploitable2, old OpenSSH) ──
    try:
        paramiko.Transport._preferred_ciphers = (
            "aes128-ctr", "aes256-ctr", "aes192-ctr",
            "aes128-cbc", "aes192-cbc", "aes256-cbc",
            "3des-cbc",
        )
        paramiko.Transport._preferred_kex = (
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group1-sha1",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "curve25519-sha256",
        )
        paramiko.Transport._preferred_keys = (
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "ssh-rsa",
            "ssh-dss",
        )
        paramiko.Transport._preferred_pubkeys = (
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ssh-rsa",
            "ssh-dss",
        )
    except Exception:
        pass

except ImportError:
    _PARAMIKO_OK = False


# ─────────────────────────────────────────────────────────────────────────────
#  LOGIN RESULT
# ─────────────────────────────────────────────────────────────────────────────

class LoginResult:
    def __init__(self, success, password, reason="", status_code=0,
                 final_url="", cookies=None, token="", warning="", auth_type=""):
        self.success     = success
        self.password    = password
        self.reason      = reason
        self.status_code = status_code
        self.final_url   = final_url
        self.cookies     = cookies or {}
        self.token       = token
        self.warning     = warning
        self.auth_type   = auth_type

    def __bool__(self):
        return self.success

    def __repr__(self):
        s = "SUCCESS" if self.success else "FAIL"
        return f"<LoginResult {s} pw={self.password!r} auth={self.auth_type!r} reason={self.reason!r}>"


# ─────────────────────────────────────────────────────────────────────────────
#  HOST KEY POLICY
# ─────────────────────────────────────────────────────────────────────────────

class _AutoAcceptPolicy(paramiko.MissingHostKeyPolicy if _PARAMIKO_OK else object):
    """Silently accepts any host key — lab/authorized use only."""
    def missing_host_key(self, client, hostname, key):
        pass


# ─────────────────────────────────────────────────────────────────────────────
#  TARGET PARSER
# ─────────────────────────────────────────────────────────────────────────────

def _parse_target(target: str, default_port: int = 22) -> tuple:
    """
    Parse target into (host, port). Handles all formats:
      "192.168.1.10"          → ("192.168.1.10",  22)
      "192.168.1.10:2222"     → ("192.168.1.10",  2222)
      "ssh://10.0.0.1:2222"   → ("10.0.0.1",      2222)
      "user@192.168.1.10"     → ("192.168.1.10",  22)
      "[::1]:22"              → ("::1",            22)   IPv6
      "2001:db8::1"           → ("2001:db8::1",   22)   bare IPv6
    """
    for scheme in ("ssh://",):
        if target.lower().startswith(scheme):
            target = target[len(scheme):]
            break

    if "@" in target:
        target = target.split("@", 1)[1]

    target = target.strip().rstrip("/")

    # IPv6 bracket notation: [::1]:22
    if target.startswith("["):
        end = target.find("]")
        if end != -1:
            host = target[1:end]
            rest = target[end + 1:]
            if rest.startswith(":"):
                try:
                    return host, int(rest[1:])
                except ValueError:
                    pass
            return host, default_port

    # Bare IPv6 (multiple colons, no brackets)
    if target.count(":") > 1:
        return target, default_port

    # IPv4 / hostname with optional :port
    if ":" in target:
        host, port_str = target.rsplit(":", 1)
        try:
            return host.strip(), int(port_str)
        except ValueError:
            pass

    return target, default_port


# ─────────────────────────────────────────────────────────────────────────────
#  ERROR CLASSIFIER
# ─────────────────────────────────────────────────────────────────────────────

def _classify_error(exc: Exception) -> tuple:
    """Returns (is_fatal, reason, warning)."""
    msg = str(exc).lower()

    if any(k in msg for k in ["too many", "rate limit", "throttl", "flood", "maximum auth"]):
        return False, f"rate limited: {exc}", "RATE LIMIT detected — slow down attempts"

    if any(k in msg for k in ["locked", "disabled", "suspended", "blocked", "account lock"]):
        return True, f"account locked: {exc}", "ACCOUNT LOCKOUT — stop testing this user"

    if "connection refused" in msg:
        return True, "connection refused — SSH port is closed", "SSH port closed or filtered"

    if "no route" in msg or "unreachable" in msg:
        return True, "host unreachable", "Check IP address and network connectivity"

    if "name or service not known" in msg or "nodename nor servname" in msg:
        return True, "hostname not found (DNS failed)", ""

    if "timed out" in msg or isinstance(exc, (socket.timeout, TimeoutError)):
        return False, "connection timed out", ""

    if "incompatible" in msg or "no matching" in msg or "no acceptable" in msg:
        return False, "cipher/kex incompatible — legacy mode will be tried", ""

    if "no existing session" in msg or "eof" in msg:
        return False, "SSH session dropped unexpectedly", ""

    return False, f"SSH error: {exc}", ""


# ─────────────────────────────────────────────────────────────────────────────
#  KEYBOARD-INTERACTIVE AUTH
# ─────────────────────────────────────────────────────────────────────────────

def _ki_handler(password: str):
    def handler(title, instructions, prompt_list):
        return [password for _ in prompt_list]
    return handler


def _try_keyboard_interactive(host, port, username, password, timeout) -> tuple:
    """Returns (success: bool, reason: str)."""
    transport = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)
        transport.auth_interactive(username=username, handler=_ki_handler(password))
        if transport.is_authenticated():
            transport.close()
            return True, "keyboard-interactive auth succeeded"
        transport.close()
        return False, "keyboard-interactive: not authenticated"
    except paramiko.AuthenticationException:
        return False, "keyboard-interactive: wrong password"
    except Exception as exc:
        return False, f"keyboard-interactive error: {exc}"
    finally:
        if transport:
            try:
                if transport.is_active():
                    transport.close()
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────────────────────
#  PASSWORD AUTH (with optional legacy cipher support)
# ─────────────────────────────────────────────────────────────────────────────

def _try_password_auth(host, port, username, password, timeout, legacy=False) -> tuple:
    """
    Returns (success, auth_type, reason, warning, is_fatal).
    legacy=True enables old ciphers for routers/embedded devices.
    """
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(_AutoAcceptPolicy())

    connect_kwargs = dict(
        hostname       = host,
        port           = port,
        username       = username,
        password       = password,
        timeout        = timeout,
        banner_timeout = max(timeout, 15),
        auth_timeout   = timeout,
        allow_agent    = False,
        look_for_keys  = False,
    )

    # Legacy cipher support for old devices (Cisco, MikroTik, old Linux)
    if legacy:
        connect_kwargs["disabled_algorithms"] = {
            "pubkeys": [],
        }
        # Patch preferred ciphers to include legacy ones
        try:
            paramiko.Transport._preferred_ciphers = (
                "aes128-ctr", "aes256-ctr",
                "aes128-cbc", "aes256-cbc", "3des-cbc",
            )
            paramiko.Transport._preferred_kex = (
                "diffie-hellman-group14-sha256",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group-exchange-sha256",
            )
        except Exception:
            pass

    try:
        client.connect(**connect_kwargs)
        client.close()
        return True, "password", "password auth succeeded", "", False

    except paramiko.AuthenticationException:
        client.close()
        return False, "password", "wrong password", "", False

    except paramiko.BadAuthenticationType as exc:
        allowed = getattr(exc, "allowed_types", [])
        client.close()
        return False, "password", f"server allows only: {allowed}", "", False

    except paramiko.SSHException as exc:
        client.close()
        is_fatal, reason, warning = _classify_error(exc)
        return False, "password", reason, warning, is_fatal

    except (socket.timeout, TimeoutError):
        client.close()
        return False, "password", "timed out", "", False

    except (ConnectionRefusedError, OSError) as exc:
        client.close()
        is_fatal, reason, warning = _classify_error(exc)
        return False, "password", reason, warning, is_fatal

    except Exception as exc:
        client.close()
        return False, "password", f"unexpected: {exc}", "", False


# ─────────────────────────────────────────────────────────────────────────────
#  KEY-BASED AUTH
# ─────────────────────────────────────────────────────────────────────────────

def _try_key_auth(host, port, username, key_path, timeout, passphrase=None) -> tuple:
    """Returns (success: bool, reason: str). Tries RSA, ECDSA, Ed25519, DSA."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(_AutoAcceptPolicy())

    key_path = Path(key_path).expanduser()
    if not key_path.exists():
        return False, f"key file not found: {key_path}"

    key = None
    for key_type in [paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey, paramiko.DSSKey]:
        try:
            key = key_type.from_private_key_file(str(key_path), password=passphrase)
            break
        except paramiko.PasswordRequiredException:
            return False, "key is encrypted — provide --passphrase"
        except Exception:
            continue

    if key is None:
        return False, "could not load key (unsupported format or corrupt file)"

    try:
        client.connect(
            hostname=host, port=port, username=username,
            pkey=key, timeout=timeout,
            banner_timeout=max(timeout, 15), auth_timeout=timeout,
            allow_agent=False, look_for_keys=False,
        )
        client.close()
        return True, f"key auth succeeded ({type(key).__name__})"
    except paramiko.AuthenticationException:
        client.close()
        return False, "key rejected by server"
    except Exception as exc:
        client.close()
        return False, f"key auth error: {exc}"


# ─────────────────────────────────────────────────────────────────────────────
#  MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def try_login(
    target:     str,
    username:   str,
    password:   str,
    timeout:    int  = 10,
    port:       int  = 22,
    key_path:   str  = None,
    passphrase: str  = None,
    legacy:     bool = False,
    **kwargs,
) -> LoginResult:
    """
    Universal SSH login tester.

    Auth flow (automatic):
      1. Key auth          (if key_path provided)
      2. Password auth     (standard)
      3. Keyboard-interactive fallback (if password auth rejected)
      4. Legacy cipher retry           (if cipher/kex incompatible)

    Works on:
      - Linux/Unix SSH servers (OpenSSH, Dropbear)
      - Windows 10/11 OpenSSH Server
      - Metasploitable2 / lab VMs
      - Cisco, MikroTik, Juniper (with legacy=True or auto-retry)
      - Docker SSH containers
      - Any standard SSH server on any port
      - IPv4 and IPv6 targets
    """
    if not _PARAMIKO_OK:
        return LoginResult(False, password,
                           reason="paramiko not installed — pip install paramiko",
                           warning="Missing dependency")

    host, resolved_port = _parse_target(target, default_port=port)

    # ── Key authentication ───────────────────────────────────────────────────
    if key_path:
        pp = passphrase or password
        success, reason = _try_key_auth(host, resolved_port, username,
                                        key_path, timeout, passphrase=pp)
        return LoginResult(
            success, password,
            reason    = reason,
            auth_type = "key",
            final_url = f"ssh://{host}:{resolved_port}" if success else "",
        )

    # ── Password authentication ──────────────────────────────────────────────
    success, auth_type, reason, warning, is_fatal = _try_password_auth(
        host, resolved_port, username, password, timeout, legacy=legacy
    )

    if success:
        return LoginResult(
            True, password,
            reason    = reason,
            auth_type = auth_type,
            final_url = f"ssh://{host}:{resolved_port}",
        )

    if is_fatal:
        return LoginResult(False, password, reason=reason,
                           warning=warning, auth_type=auth_type)

    # ── Keyboard-interactive fallback ────────────────────────────────────────
    ki_success, ki_reason = _try_keyboard_interactive(
        host, resolved_port, username, password, timeout
    )
    if ki_success:
        return LoginResult(
            True, password,
            reason    = ki_reason,
            auth_type = "keyboard-interactive",
            final_url = f"ssh://{host}:{resolved_port}",
        )

    # ── Legacy cipher auto-retry ─────────────────────────────────────────────
    if not legacy and ("incompatible" in reason or "no matching" in reason
                       or "no acceptable" in reason):
        success2, at2, reason2, warning2, fatal2 = _try_password_auth(
            host, resolved_port, username, password, timeout, legacy=True
        )
        if success2:
            return LoginResult(
                True, password,
                reason    = f"{reason2} (via legacy ciphers)",
                auth_type = at2,
                final_url = f"ssh://{host}:{resolved_port}",
            )

    return LoginResult(False, password,
                       reason=reason, warning=warning, auth_type=auth_type)


# ─────────────────────────────────────────────────────────────────────────────
#  BACKWARDS COMPATIBILITY
# ─────────────────────────────────────────────────────────────────────────────

def attempt(target, username, password, timeout=10, port=22):
    """Legacy alias — returns (success: bool, password: str)."""
    r = try_login(target, username, password, timeout=timeout, port=port)
    return r.success, r.password


# ─────────────────────────────────────────────────────────────────────────────
#  DIRECT CLI
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    if not _PARAMIKO_OK:
        print("[!] Install paramiko: pip install paramiko")
        sys.exit(1)

    print("\n  SSH Module — Universal Edition")
    print("  " + "─" * 50)
    print("  Parser Tests:")
    for raw, exp_port, exp_host in [
        ("192.168.1.10",        22,   "192.168.1.10"),
        ("192.168.1.10:2222",   2222, "192.168.1.10"),
        ("ssh://10.0.0.1",      22,   "10.0.0.1"),
        ("ssh://10.0.0.1:2222", 2222, "10.0.0.1"),
        ("[::1]:22",            22,   "::1"),
        ("2001:db8::1",         22,   "2001:db8::1"),
        ("root@10.0.0.1",       22,   "10.0.0.1"),
    ]:
        host, prt = _parse_target(raw)
        ok = host == exp_host and prt == exp_port
        print(f"    {'✓' if ok else '✗'}  '{raw}' → {host}:{prt}")

    if len(sys.argv) >= 4:
        tgt   = sys.argv[1]
        user  = sys.argv[2]
        pw    = sys.argv[3]
        prt   = int(sys.argv[4]) if len(sys.argv) > 4 else 22
        kpath = sys.argv[5] if len(sys.argv) > 5 else None

        print(f"\n  Live Test → {tgt}:{prt}  user={user}  pass={pw}")
        r = try_login(tgt, user, pw, timeout=10, port=prt, key_path=kpath)
        print(f"  Result    : {'SUCCESS ✓' if r.success else 'FAIL ✗'}")
        print(f"  Auth type : {r.auth_type}")
        print(f"  Reason    : {r.reason}")
        if r.final_url:  print(f"  Final URL : {r.final_url}")
        if r.warning:    print(f"  ⚠ Warning : {r.warning}")
    else:
        print("""
  Usage:
    python modules/ssh.py <target> <user> <password> [port] [key_file]

  Examples:
    python modules/ssh.py 192.168.194.146 msfadmin msfadmin
    python modules/ssh.py 192.168.194.146 msfadmin msfadmin 22
    python modules/ssh.py 10.0.0.1 admin password 2222
    python modules/ssh.py 10.0.0.1 root ignored 22 ~/.ssh/id_rsa
        """)
