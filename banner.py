from colorama import init, Fore, Back, Style
import time
import sys

init(autoreset=True)

# ─────────────────────────────────────────────
# Color Shortcuts
# ─────────────────────────────────────────────
P  = Fore.MAGENTA            # Purple  — brand primary
LP = Fore.LIGHTMAGENTA_EX    # Light Purple — accent
T  = Fore.CYAN               # Teal    — highlights
LT = Fore.LIGHTCYAN_EX       # Light Teal
R  = Fore.RED                # Red     — warnings
Y  = Fore.YELLOW             # Yellow  — info
W  = Fore.WHITE              # White   — text
DW = Fore.LIGHTWHITE_EX      # Bright White — visible secondary text (was LIGHTBLACK_EX/gray, too dark)
GR = Fore.LIGHTBLACK_EX      # Gray — for separators only
B  = Style.BRIGHT
D  = Style.DIM
RS = Style.RESET_ALL

# ─────────────────────────────────────────────
# Banner
# ─────────────────────────────────────────────
def print_banner():
    top_line    = f"{DW}  {'─' * 64}{RS}"
    bottom_line = f"{DW}  {'─' * 64}{RS}"

    logo_lines = [
        f"  {P}{B}██████╗{RS}{P}██╗   ██╗{RS}{LP}██████╗ {RS}{T}███████╗{RS}{LT}██████╗ {RS}     {P}{B}██████╗ {RS}{T}███████╗{RS}",
        f" {P}{B}██╔════╝{RS}{P}╚██╗ ██╔╝{RS}{LP}██╔══██╗{RS}{T}██╔════╝{RS}{LT}██╔══██╗{RS}    {P}{B}██╔═══██╗{RS}{T}██╔════╝{RS}",
        f" {P}{B}██║     {RS}{P} ╚████╔╝ {RS}{LP}██████╔╝{RS}{T}█████╗  {RS}{LT}██████╔╝{RS}    {P}{B}██║   ██║{RS}{T}███████╗{RS}",
        f" {P}{B}██║     {RS}{P}  ╚██╔╝  {RS}{LP}██╔══██╗{RS}{T}██╔══╝  {RS}{LT}██╔══██╗{RS}    {P}{B}██║   ██║{RS}{T}╚════██║{RS}",
        f" {P}{B}╚██████╗{RS}{P}   ██║   {RS}{LP}██████╔╝{RS}{T}███████╗{RS}{LT}██║  ██║{RS}    {P}{B}╚██████╔╝{RS}{T}███████║{RS}",
        f"  {P}{B}╚═════╝{RS}{P}   ╚═╝   {RS}{LP}╚═════╝ {RS}{T}╚══════╝{RS}{LT}╚═╝  ╚═╝{RS}     {P}{B}╚═════╝ {RS}{T}╚══════╝{RS}",
    ]

    tag_line    = f"\n{W}{B}{'CYBER ORCHESTRATION STUDIO':^66}{RS}"
    version     = f"{LT}{B}{'v1.0.0':^66}{RS}"                                          # bright light-cyan — clearly visible
    quote       = f"{Fore.LIGHTMAGENTA_EX}{B}{'\"Offensive by design. Defensive by purpose.\"':^66}{RS}"  # bright magenta — no DIM
    sub         = f"{Fore.LIGHTWHITE_EX}{'Orchestration Studio  ·  Lab Use Only':^66}{RS}\n"              # bright white — replaces gray

    badge_os    = f"  {Back.MAGENTA}{Fore.WHITE}{B}  CYBER OS  {RS}"
    badge_lab   = f"{Back.RED}{Fore.WHITE}{B}  LAB ONLY  {RS}"
    badge_ai    = f"{Back.CYAN}{Fore.BLACK}{B}  AI POWERED  {RS}"
    badge_py    = f"{Back.BLUE}{Fore.WHITE}{B}  PYTHON 3.10+  {RS}"
    badges      = f"\n{badge_os} {badge_lab} {badge_ai} {badge_py}\n"

    sep         = f"\n  {T}{'━' * 62}{RS}\n"

    print()
    print(f"  {GR}{'─' * 64}{RS}")  # separator uses gray
    print()
    for line in logo_lines:
        print(line)
    print(tag_line)
    print(version)
    print(quote)
    print(sub)
    print(badges)
    print(sep)


# ─────────────────────────────────────────────
# Status Helpers
# ─────────────────────────────────────────────
def success(msg):
    print(f"  {T}{B}[+]{RS} {W}{msg}{RS}")

def fail(msg):
    print(f"  {R}{B}[-]{RS} {Fore.LIGHTWHITE_EX}{msg}{RS}")

def info(msg):
    print(f"  {LP}{B}[*]{RS} {W}{msg}{RS}")

def warn(msg):
    print(f"  {Y}{B}[!]{RS} {Y}{msg}{RS}")

def section(title):
    print(f"\n  {T}┌─ {B}{title}{RS}")

def item(label, value):
    print(f"  {T}│  {RS}{Fore.LIGHTWHITE_EX}{label:<14}{RS}{W}{B}{value}{RS}")

def section_end():
    print(f"  {T}└{'─' * 48}{RS}\n")


# ─────────────────────────────────────────────
# Attempt Logger (inline during brute)
# ─────────────────────────────────────────────
def log_attempt(protocol, username, password, result):
    proto_color = {
        "http": Fore.CYAN,
        "ftp":  Fore.YELLOW,
        "ssh":  Fore.MAGENTA,
    }.get(protocol.lower(), Fore.WHITE)

    proto_tag = f"{proto_color}{B}[{protocol.upper():^4}]{RS}"
    creds     = f"{Fore.LIGHTWHITE_EX}{username}{RS}{W}:{RS}{W}{B}{password:<20}{RS}"

    if result:
        status = f"{T}{B}  SUCCESS ✓{RS}"
    else:
        status = f"{R}{D}  FAIL{RS}"

    print(f"  {proto_tag} {creds}{status}")


# ─────────────────────────────────────────────
# Demo — remove in production
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print_banner()

    section("Session Config")
    item("Module",   "HTTP")
    item("Target",   "http://localhost/login")
    item("Username", "admin")
    item("Wordlist", "wordlists/common.txt")
    item("Threads",  "10")
    section_end()

    info("Starting authentication test...")
    time.sleep(0.3)

    demo_attempts = [
        ("http", "admin", "123456",   False),
        ("http", "admin", "password", False),
        ("http", "admin", "admin123", False),
        ("http", "admin", "12345",    True),
    ]

    for proto, user, pwd, res in demo_attempts:
        log_attempt(proto, user, pwd, res)
        time.sleep(0.15)

    print()
    success("Password found: 12345")
    warn("Weak password detected — advise immediate change.")
    print()
