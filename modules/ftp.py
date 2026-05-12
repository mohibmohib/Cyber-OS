"""
modules/ftp.py — FTP authentication testing module.

Supports:
  - Standard FTP login via ftplib (port 21)
  - Explicit FTPS (FTP over TLS) via ftplib.FTP_TLS
  - Configurable port
  - Graceful handling of connection errors, bans, and timeouts

Usage via orchestrator:
    result = try_login(
        target   = "192.168.1.10",
        username = "admin",
        password = "hunter2",
        timeout  = 10,
    )

Direct test:
    python modules/ftp.py
"""

import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import ftplib
import socket


# ─────────────────────────────────────────────
# Error classification
# ─────────────────────────────────────────────

# FTP reply codes that mean "wrong password" — not a network error
_AUTH_FAIL_CODES = ("530", "430", "421 too many")

# FTP reply codes that mean the server is blocking us — back off
_BAN_CODES = ("421", "530 login incorrect", "550")


def _is_auth_failure(error_msg: str) -> bool:
    """Return True if the FTP error is a credential rejection (not a network issue)."""
    msg = error_msg.lower()
    return any(code in msg for code in _AUTH_FAIL_CODES)


def _parse_host_port(target: str, default_port: int = 21) -> tuple[str, int]:
    """
    Parse a target string into (host, port).

    Accepts:
        "192.168.1.10"          → ("192.168.1.10", 21)
        "192.168.1.10:2121"     → ("192.168.1.10", 2121)
        "ftp://192.168.1.10"    → ("192.168.1.10", 21)
    """
    # Strip ftp:// or ftps:// scheme
    for scheme in ("ftps://", "ftp://"):
        if target.lower().startswith(scheme):
            target = target[len(scheme):]
            break

    # Remove trailing path
    target = target.split("/")[0]

    if ":" in target:
        host, port_str = target.rsplit(":", 1)
        try:
            return host.strip(), int(port_str)
        except ValueError:
            pass

    return target.strip(), default_port


# ─────────────────────────────────────────────
# Core try_login
# ─────────────────────────────────────────────

def try_login(
    target:   str,
    username: str,
    password: str,
    timeout:  int  = 10,
    port:     int  = 21,
    use_tls:  bool = False,
) -> bool:
    """
    Attempt FTP login on a lab server.

    Args:
        target:   Hostname or IP (optionally with :port suffix).
        username: FTP username.
        password: FTP password.
        timeout:  Socket timeout in seconds.
        port:     FTP port (default 21). Overridden if :port is in target.
        use_tls:  Use explicit FTPS (FTP_TLS) instead of plain FTP.

    Returns:
        True if login succeeded, False otherwise.
    """
    host, port = _parse_host_port(target, default_port=port)

    ftp_class = ftplib.FTP_TLS if use_tls else ftplib.FTP

    try:
        with ftp_class() as ftp:
            ftp.connect(host=host, port=port, timeout=timeout)

            if use_tls:
                ftp.auth()      # upgrade to TLS
                ftp.prot_p()    # protect data channel

            ftp.login(user=username, passwd=password)

            # If we reach here, login succeeded
            ftp.quit()
            return True

    except ftplib.error_perm as exc:
        # 530 = Login incorrect, 430 = Invalid username/password
        # These are expected auth failures — not an error worth logging loudly
        _ = exc
        return False

    except ftplib.error_temp as exc:
        # 421 = Service not available (possible ban or overload)
        _ = exc
        return False

    except (socket.timeout, TimeoutError):
        return False

    except (ConnectionRefusedError, OSError):
        # Server is down or unreachable
        return False

    except Exception:
        return False


# ─────────────────────────────────────────────
# Self-test (requires a local FTP server)
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import threading
    import os

    # ── Attempt to spin up a minimal FTP server with pyftpdlib ──
    try:
        from pyftpdlib.handlers  import FTPHandler
        from pyftpdlib.servers   import FTPServer
        from pyftpdlib.authorizers import DummyAuthorizer

        authorizer = DummyAuthorizer()
        authorizer.add_user("admin", "correct_password",
                            homedir=os.getcwd(), perm="elradfmwMT")
        authorizer.add_anonymous(os.getcwd())

        handler            = FTPHandler
        handler.authorizer = authorizer
        handler.passive_ports = range(60000, 60010)

        server = FTPServer(("127.0.0.1", 12121), handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        target = "127.0.0.1:12121"
        print("[*] pyftpdlib mock FTP server started on port 12121")

    except ImportError:
        print("[!] pyftpdlib not installed — install with: pip install pyftpdlib")
        print("    Skipping live server test. Showing parse/logic tests only.\n")
        server = None
        target = None

    # ── Field parsing unit tests (always run) ──
    print("\n  FTP Module — parse tests\n  " + "─" * 40)
    cases = [
        ("192.168.1.10",         (21,   "192.168.1.10")),
        ("192.168.1.10:2121",    (2121, "192.168.1.10")),
        ("ftp://10.0.0.1",       (21,   "10.0.0.1")),
        ("ftp://10.0.0.1:2222",  (2222, "10.0.0.1")),
    ]
    for raw, (exp_port, exp_host) in cases:
        host, port = _parse_host_port(raw)
        ok = host == exp_host and port == exp_port
        print(f"  {'✓' if ok else '✗'} '{raw}' → {host}:{port}")

    # ── Live login tests (only if server is running) ──
    if target:
        from core.logger import setup_logger, log_attempt
        setup_logger(disabled=True)

        print("\n  FTP Module — login tests\n  " + "─" * 40)
        tests = [
            ("admin", "wrong_pass",       False),
            ("admin", "correct_password", True),
            ("nobody","anything",         False),
        ]
        for user, pw, expected in tests:
            result = try_login(target, user, pw, timeout=5)
            ok     = result == expected
            log_attempt("ftp", user, pw, result)
            print(f"  {'✓' if ok else '✗'} Test {'PASS' if ok else 'FAIL (unexpected)'}")

        server.close_all()

    print()
