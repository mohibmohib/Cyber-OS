"""
main.py — CLI entry point for the modular cybersecurity testing framework.

Usage examples:
  python main.py -m http  --target http://localhost/login -u admin -w wordlist.txt
  python main.py -m ssh   --target 192.168.1.10          -u root  -w wordlist.txt -t 10
  python main.py -m ftp   --target 192.168.1.10          -u admin -w wordlist.txt
  python main.py -m http  --target http://localhost/login -u admin --generate-wordlist --name ali --year 2002
  python main.py --analyze http://localhost/login
  python main.py --chat
"""

import argparse
import asyncio
import sys
import os
from banner import print_banner, success, fail, info, warn, section, item, section_end
from datetime import datetime
from dotenv import load_dotenv
load_dotenv()
# ─────────────────────────────────────────────
# Banner
# ─────────────────────────────────────────────

BANNER = r"""
  ██████╗██╗   ██╗██████╗ ███████╗██████╗      ██████╗ ███████╗
 ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗    ██╔═══██╗██╔════╝
 ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝    ██║   ██║███████╗
 ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗    ██║   ██║╚════██║
 ╚██████╗   ██║   ██████╔╝███████╗██║  ██║    ╚██████╔╝███████║
  ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝     ╚═════╝ ╚══════╝

  Modular Authentication Testing Framework — Lab Use Only
  ─────────────────────────────────────────────────────────
"""


# ─────────────────────────────────────────────
# Argument parser
# ─────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyber_os",
        description="Modular authentication testing framework (controlled lab environments only)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  HTTP login test:
    python main.py -m http --target http://localhost/login -u admin -w wordlist.txt

  SSH test with 10 threads:
    python main.py -m ssh --target 192.168.1.10 -u root -w wordlist.txt -t 10

  FTP test with auto-generated wordlist:
    python main.py -m ftp --target 192.168.1.10 -u admin --generate-wordlist --name ali --year 2002

  Analyze a login form (no attack):
    python main.py --analyze http://localhost/login

  Start the AI assistant chat:
    python main.py --chat

  Analyze last session logs with AI:
    python main.py --analyze-logs logs/session.log
        """
    )

    # ── Mode selection ──────────────────────────────
    mode_group = parser.add_argument_group("mode (choose one)")
    mode_ex = mode_group.add_mutually_exclusive_group()

    mode_ex.add_argument(
        "-m", "--module",
        choices=["http","https", "ftp", "ssh"],
        metavar="MODULE",
        help="Auth module to run: http | ftp | ssh"
    )
    mode_ex.add_argument(
        "--analyze",
        metavar="URL",
        help="Analyze a login page form structure (no credentials sent)"
    )
    mode_ex.add_argument(
        "--chat",
        action="store_true",
        help="Start the interactive AI assistant"
    )
    mode_ex.add_argument(
        "--analyze-logs",
        metavar="LOG_FILE",
        help="Feed a log file to the AI for analysis"
    )
    mode_ex.add_argument(
    "--generate-only",
    action="store_true",
    help="Generate and save a wordlist file without running any module"
    )
	

    # ── Auth module options ─────────────────────────
    auth_group = parser.add_argument_group("auth module options")

    auth_group.add_argument(
        "--target", "-tgt",
        metavar="TARGET",
        help="Target URL (HTTP) or host IP/hostname (SSH/FTP)"
    )
    auth_group.add_argument(
       "--port", "-p",
       type=int,
       default=None,
       metavar="PORT",
       help="Target port (default: 22 for SSH, 21 for FTP, auto for HTTP)"
    )	
    auth_group.add_argument(
       "-u", "--username",
       metavar="USERNAME",
       help="Single username to test"
    )
    auth_group.add_argument(
       "-U", "--userlist",
       metavar="FILE",
       help="Path to username list file (one username per line)"
    )


    # Wordlist: file OR auto-generate
    wordlist_group = auth_group.add_mutually_exclusive_group()
    wordlist_group.add_argument(
        "-w", "--wordlist",
        metavar="FILE",
        help="Path to wordlist file (one password per line)"
    )
    wordlist_group.add_argument(
        "--generate-wordlist",
        action="store_true",
        help="Auto-generate a wordlist (requires --name and --year)"
    )

    auth_group.add_argument(
        "-t", "--threads",
        type=int,
        default=5,
        metavar="N",
        help="Number of concurrent threads (default: 5, max: 50)"
    )
    auth_group.add_argument(
        "--timeout",
        type=int,
        default=10,
        metavar="SECS",
        help="Connection timeout in seconds (default: 10)"
    )
    auth_group.add_argument(
        "--delay",
        type=float,
        default=0.0,
        metavar="SECS",
        help="Delay between attempts in seconds (default: 0)"
    )
    auth_group.add_argument(
        "--stop-on-success",
        action="store_true",
        default=True,
        help="Stop all threads once a valid password is found (default: on)"
    )

    # ── Wordlist generator options ──────────────────
    gen_group = parser.add_argument_group("wordlist generator options (used with --generate-wordlist)")
    gen_group.add_argument("--name",    metavar="NAME",     help="Target name for wordlist generation")
    gen_group.add_argument("--year",    metavar="YEAR",     help="Target birth year")
    gen_group.add_argument("--keywords",metavar="KW",       nargs="+", help="Extra keywords to include")

    # ── Output options ──────────────────────────────
    out_group = parser.add_argument_group("output options")
    out_group.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Save JSON report to this path (default: reports/report_<timestamp>.json)"
    )
    out_group.add_argument(
        "--no-log",
        action="store_true",
        help="Disable file logging (console output only)"
    )
    out_group.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress banner and non-essential output"
    )

    return parser


# ─────────────────────────────────────────────
# Input validation
# ─────────────────────────────────────────────

def validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser):
    """Validate argument combinations before running anything."""

    # Auth module mode requires --target and --username
    if args.module:
        if not args.target:
            parser.error(f"-m {args.module} requires --target")
        if not args.username and not getattr(args, "userlist", None):
            parser.error(f"-m {args.module} requires -u <username> or -U <userlist_file>")

        if getattr(args, "userlist", None) and not os.path.isfile(args.userlist):
            parser.error(f"userlist file not found: {args.userlist}")

        # Need either a wordlist file or --generate-wordlist
        if not args.wordlist and not args.generate_wordlist:
            parser.error("provide -w <wordlist_file> or --generate-wordlist")

        # If generating wordlist, name and year are required
        if args.generate_wordlist and (not args.name or not args.year):
            parser.error("--generate-wordlist requires --name and --year")

        # Clamp threads to a sane range
        if not (1 <= args.threads <= 50):
            parser.error("--threads must be between 1 and 50")

        # Validate wordlist file exists
        if args.wordlist and not os.path.isfile(args.wordlist):
            parser.error(f"wordlist file not found: {args.wordlist}")

    # --analyze-logs requires the file to exist
    if args.analyze_logs and not os.path.isfile(args.analyze_logs):
        parser.error(f"log file not found: {args.analyze_logs}")


# ─────────────────────────────────────────────
# Module routing helpers
# ─────────────────────────────────────────────
def run_generate_only(args):
    """Generate a wordlist and save it to a file."""
    from wordlist.generator import generate, save_wordlist
    import os

    if not args.name or not args.year:
        print("[!] --generate-only requires --name and --year")
        sys.exit(1)

    keywords = args.keywords or []
    words    = generate(args.name, args.year, keywords)

    # Save to file
    os.makedirs("wordlist", exist_ok=True)
    out = args.output or f"wordlist/{args.name}_{args.year}_wordlist.txt"
    save_wordlist(words, out)

    print(f"[*] Generated {len(words)} passwords")
    print(f"[*] Saved to : {out}")
    print(f"\n  Sample (first 15):")
    for w in words[:15]:
        print(f"    {w}")

def load_wordlist(args) -> list[str]:
    """Return password list from file or generator."""
    if args.wordlist:
        from core.logger import get_logger
        log = get_logger()
        log.info(f"Loading wordlist from: {args.wordlist}")
        with open(args.wordlist, "r", errors="ignore") as f:
            words = [line.strip() for line in f if line.strip()]
        print(f"[*] Loaded {len(words)} passwords from {args.wordlist}")
        return words

    if args.generate_wordlist:
        from wordlist.generator import generate
        keywords = args.keywords or []
        words = generate(args.name, args.year, keywords)
        print(f"[*] Generated {len(words)} passwords for '{args.name}' / '{args.year}'")
        return words

    return []

def run_auth_module(args):
    """Route to the correct auth module and start the async executor."""
    from core.logger import setup_logger, save_report
    setup_logger(disabled=args.no_log)

    # ── Calculate port FIRST before any print statements ──────────────────
    default_ports = {"ssh": 22, "ftp": 21, "http": 80, "https": 443}
    port = getattr(args, "port", None) or default_ports.get(args.module, 22)

    print(f"\n[*] Module   : {args.module.upper()}")
    print(f"[*] Target   : {args.target}")
    print(f"[*] Port     : {port}")
    if getattr(args, "userlist", None):
       print(f"[*] Userlist : {args.userlist}")
    else:
        print(f"[*] Username : {args.username}")
    print(f"[*] Threads  : {args.threads}")
    print(f"[*] Timeout  : {args.timeout}s")
    if args.delay:
        print(f"[*] Delay    : {args.delay}s per attempt")
    print()

    wordlist = load_wordlist(args)
    if not wordlist:
        print("[!] Wordlist is empty. Aborting.")
        sys.exit(1)

    # Build the config dict that orchestrator expects
# ── Build username list ──────────────────────────────────────────────
    if getattr(args, "userlist", None):
        with open(args.userlist, "r", errors="ignore") as f:
            usernames = [line.strip() for line in f if line.strip()]
        print(f"[*] Loaded {len(usernames)} usernames from {args.userlist}")
    else:
        usernames = [args.username]

    from core.orchestrator import orchestrate
    start_time = datetime.now()

    # ── Loop through each username ───────────────────────────────────────
    all_results = []
    for uname in usernames:
        print(f"\n[*] Testing username: {uname}")

        config = {
            "module":          args.module,
            "target":          args.target,
            "port":            port,
            "username":        uname,
            "threads":         args.threads,
            "timeout":         args.timeout,
            "delay":           args.delay,
            "stop_on_success": args.stop_on_success,
        }

        try:
            result = asyncio.run(orchestrate(config, wordlist))
            all_results.append({"username": uname, **result})
        except KeyboardInterrupt:
            print("\n[!] Interrupted by user.")
            sys.exit(0)

        # Stop testing more usernames if found and stop_on_success
        if result.get("success") and args.stop_on_success:
            break

    # ── Multi-user summary ───────────────────────────────────────────────
    if len(usernames) > 1:
        print("\n" + "─" * 60)
        print("   Multi-User Summary")
        print("─" * 60)
        for r in all_results:
            status = "SUCCESS ✓" if r["success"] else "NOT FOUND ✗"
            pw     = f"  →  password: {r['password']}" if r["success"] else ""
            print(f"  {r['username']:<20} {status}{pw}")
        print("─" * 60)

    # Use last result for report
    result = all_results[-1] if all_results else {"success": False, "attempts": 0}

    # Build and save report
    elapsed = (datetime.now() - start_time).total_seconds()

    # Aggregate results across all usernames
    total_attempts = sum(r.get("attempts", 0) for r in all_results)
    winning        = next((r for r in all_results if r.get("success")), None)

    # Build and save report
    report = {
        "timestamp":  start_time.isoformat(),
        "module":     args.module,
        "target":     args.target,
        "port":       port,
        "usernames":  usernames,
        "attempts":   total_attempts,
        "elapsed_s":  round(elapsed, 2),
        "success":    winning is not None,
        "username":   winning.get("username") if winning else None,
        "password":   winning.get("password") if winning else None,
        "token":      winning.get("token", "") if winning else "",
    }

    output_path = args.output or None
    save_report(report, output_path)

    if winning:
        print(f"\n[+] SUCCESS — {winning['username']}:{winning['password']}")
    else:
        print(f"\n[-] No valid credentials found after {total_attempts} attempts.")

def run_analyze(url: str):
    """Analyze a login form — no credentials sent."""
    from web.analyzer import analyze_form, print_report
    print(f"\n[*] Analyzing login form at: {url}\n")
    report = analyze_form(url)

    if not report.forms:
        print("[-] No forms detected on this page.")
        return

    # Use the built-in pretty printer from web/analyzer.py
    print_report(report)


def run_chat():
    """Start the interactive AI assistant loop."""
    from ai.assistant import chat
    from core.logger import colorize, Color

    print("\n[*] AI Assistant started. Type 'exit' or Ctrl-C to quit.")
    print(colorize("  Commands: !cmd <desc> | !explain <topic> | exit\n", Color.DIM))

    history = []
    while True:
        try:
            user_input = input(colorize("\nYou: ", Color.CYAN + Color.BOLD)).strip()
        except (KeyboardInterrupt, EOFError):
            print("\n[*] Exiting AI assistant.")
            break

        if not user_input:
            continue
        if user_input.lower() in ("exit", "quit", "q"):
            print("[*] Goodbye.")
            break

        try:
            reply, history = chat(user_input, history=history)

            # Keep history to last 10 turns
            if len(history) > 20:
                history = history[-20:]

            # ── Print clean formatted reply ──────────────
            print()
            print(colorize("─" * 60, Color.DIM))
            print(colorize(" AI Assistant", Color.MAGENTA + Color.BOLD))
            print(colorize("─" * 60, Color.DIM))

            # Format reply line by line
            for line in reply.split("\n"):
                # Code blocks
                if line.strip().startswith("```"):
                    print(colorize(line, Color.YELLOW))
                # Bullet points
                elif line.strip().startswith(("-", "*", "•")):
                    print(colorize("  " + line.strip(), Color.CYAN))
                # Bold headers (lines ending with :)
                elif line.strip().endswith(":") and len(line.strip()) < 40:
                    print(colorize("\n  " + line.strip(), Color.GREEN + Color.BOLD))
                # Empty lines
                elif not line.strip():
                    print()
                # Normal text
                else:
                    print("  " + line)

            print(colorize("─" * 60, Color.DIM))

        except Exception as exc:
            print(colorize(f"[!] Error: {exc}", Color.RED))
            break


def run_analyze_logs(log_path: str):
    """Feed a log file to the AI for pattern analysis."""
    from ai.assistant import analyze_logs
    print(f"\n[*] Sending {log_path} to AI for analysis...\n")
    result = analyze_logs(log_path)
    print(result)


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────

def main():
    parser = build_parser()
    args   = parser.parse_args()

    # If nothing was specified at all, print help
    if len(sys.argv) == 1:
        if not args.quiet:
            # Change print(BANNER) to the function call
            print_banner() 
        parser.print_help()
        sys.exit(0)
    if not args.quiet:
        # Change print(BANNER) to the function call
        print_banner()
    validate_args(args, parser)


    # ── Route to the right feature ──────────────────
    if args.module:
        run_auth_module(args)

    elif args.analyze:
        run_analyze(args.analyze)

    elif args.chat:
        run_chat()

    elif args.analyze_logs:
        run_analyze_logs(args.analyze_logs)
    
    elif args.generate_only:
        run_generate_only(args)

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
