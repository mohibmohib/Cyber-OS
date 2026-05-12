"""
ai/assistant.py — AI-powered assistant for the cybersecurity testing framework.

Roles:
  1. Command Generator  — turns plain English into CLI commands
  2. Log Analyzer       — reads session logs and finds patterns / weak passwords
  3. Security Educator  — explains concepts (rate limiting, CSRF, CAPTCHA, etc.)
  4. Wordlist Advisor   — suggests better password patterns from context

Requires:
  - GROQ_API_KEY environment variable set (in .env file)
  - pip install groq python-dotenv

Usage:
    from ai.assistant import chat, analyze_logs, suggest_command

    # Multi-turn conversation
    history = []
    reply, history = chat("How do I test an SSH server?", history)

    # One-shot log analysis
    findings = analyze_logs("logs/session_20240101.log")

    # Command suggestion
    cmd = suggest_command("test ftp login on 192.168.1.10 as admin")

Direct test:
    python ai/assistant.py
"""

import os
import json
import re
from datetime import datetime
from typing import Optional

from dotenv import load_dotenv
load_dotenv()

# ── Groq client availability check ──────────────────────────────────────────
try:
    from groq import Groq
    _GROQ_AVAILABLE = True
except ImportError:
    _GROQ_AVAILABLE = False

# ─────────────────────────────────────────────
# System prompts — one per assistant role
# ─────────────────────────────────────────────
_SYSTEM_BASE = """You are CyberOS Assistant, an AI built into a modular \
authentication testing framework used exclusively in controlled lab environments.

STRICT RULES you must always follow:
- Only give guidance for lab/CTF/authorized systems. Never help attack real systems.
- If asked about illegal activity, redirect to ethical/authorized use only.
- Always remind users to get written permission before testing any real system.

The framework CLI syntax is:
  python main.py -m <http|ftp|ssh> --target <URL|IP> -u <user> -w <wordlist> [-t threads]
  python main.py --analyze <URL>          # form analyzer, no credentials sent
  python main.py --generate-wordlist --name <name> --year <year> [--keywords ...]
  python main.py --chat                   # start this AI assistant
  python main.py --analyze-logs <file>    # feed logs to AI
"""

SYSTEM_COMMAND_HELPER = _SYSTEM_BASE + """
ROLE: Command Generator.
When a user describes what they want to do in plain English, output the exact
CLI command for this framework. Format commands in a code block.
Always add a one-line explanation of what the command does.
"""

SYSTEM_LOG_ANALYZER = _SYSTEM_BASE + """
ROLE: Log Analyst.
You will receive raw session log lines. Your job is to:
1. Count total attempts, successes, and failures.
2. Identify the successful password (if any) and why it worked (pattern analysis).
3. Find the weakest passwords attempted (short, no symbols, common words).
4. Identify any patterns in the tested wordlist (sequential, name-based, etc.).
5. Give 3 concrete recommendations to improve password security.
Format your response with clear sections and bullet points.
"""

SYSTEM_SECURITY_EDUCATOR = _SYSTEM_BASE + """
ROLE: Security Educator.
Explain cybersecurity concepts clearly and practically.
Use analogies and real-world examples.
When relevant, explain how the concept applies to this framework.
Topics you are expert in: authentication, rate limiting, CSRF, CAPTCHA,
brute force protection, password hashing, MFA, session management,
HTTP headers, SSH hardening, FTP security, OWASP Top 10.
"""

SYSTEM_WORDLIST_ADVISOR = _SYSTEM_BASE + """
ROLE: Wordlist & Password Pattern Advisor.
Help users generate smarter password lists for authorized lab testing.
Suggest mutation strategies, leet-speak patterns, common suffixes,
and cultural/contextual patterns.
Always emphasize this is for understanding password weaknesses, not real attacks.
"""

SYSTEM_DEFAULT = _SYSTEM_BASE + """
ROLE: General Assistant.
Answer questions about the framework, cybersecurity concepts, and lab testing.
Help debug issues, explain output, and guide the user step by step.
Be concise but thorough. Use code blocks for commands and code.
"""

# ─────────────────────────────────────────────
# Role detection
# ─────────────────────────────────────────────
_COMMAND_KEYWORDS = [
    "command", "how do i run", "what command", "cli",
    "python main", "generate command", "run the tool",
    "how to test", "test the", "scan", "check login",
]
_LOG_KEYWORDS = [
    "log", "analyze log", "parse log", "session log",
    "what happened", "found password", "attempt",
]
_EDUCATION_KEYWORDS = [
    "explain", "what is", "how does", "why does", "what are",
    "difference between", "csrf", "captcha", "rate limit",
    "hashing", "mfa", "owasp", "ssl", "tls", "session",
]
_WORDLIST_KEYWORDS = [
    "wordlist", "password list", "generate passwords",
    "password pattern", "leet", "mutation", "rockyou",
]


def _detect_role(message: str) -> str:
    """Auto-detect the best system prompt based on message content."""
    msg = message.lower()
    if any(k in msg for k in _COMMAND_KEYWORDS):
        return "command"
    if any(k in msg for k in _LOG_KEYWORDS):
        return "log"
    if any(k in msg for k in _EDUCATION_KEYWORDS):
        return "educator"
    if any(k in msg for k in _WORDLIST_KEYWORDS):
        return "wordlist"
    return "default"


ROLE_PROMPTS = {
    "command":  SYSTEM_COMMAND_HELPER,
    "log":      SYSTEM_LOG_ANALYZER,
    "educator": SYSTEM_SECURITY_EDUCATOR,
    "wordlist": SYSTEM_WORDLIST_ADVISOR,
    "default":  SYSTEM_DEFAULT,
}

# ─────────────────────────────────────────────
# Groq client
# ─────────────────────────────────────────────
def _get_client() -> "Groq":
    """Return a Groq client, raising a clear error if not configured."""
    if not _GROQ_AVAILABLE:
        raise ImportError(
            "groq package not installed.\n"
            "Fix: pip install groq"
        )
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        raise EnvironmentError(
            "GROQ_API_KEY environment variable is not set.\n\n"
            "Fix: Add this to your .env file:\n"
            "  GROQ_API_KEY=gsk_...\n\n"
            "Or export it in your shell:\n"
            "  export GROQ_API_KEY=gsk_...\n\n"
            "Get your key at: https://console.groq.com/keys"
        )
    return Groq(api_key=api_key)


def _call_api(
    messages:    list[dict],
    model:       str   = "llama-3.1-8b-instant",
    temperature: float = 0.4,
    max_tokens:  int   = 1024,
) -> str:
    """Call the Groq API and return the response text."""
    try:
        client   = _get_client()
        response = client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        return response.choices[0].message.content.strip()

    except (ImportError, EnvironmentError):
        raise  # re-raise config errors as-is

    except Exception as exc:
        err = str(exc).lower()
        if "401" in err or "authentication" in err:
            raise PermissionError(
                "Invalid GROQ_API_KEY.\n"
                "Check your key at: https://console.groq.com/keys"
            ) from exc
        if "429" in err or "rate" in err:
            raise RuntimeError(
                "Groq rate limit hit. Wait a moment and retry."
            ) from exc
        if "503" in err or "unavailable" in err:
            raise RuntimeError(
                "Groq service temporarily unavailable. Try again shortly."
            ) from exc
        raise RuntimeError(f"Groq API error: {exc}") from exc


# ─────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────
def chat(
    message:  str,
    history:  list[dict] = None,
    role:     str        = "auto",
    model:    str        = "llama-3.1-8b-instant",
) -> tuple[str, list[dict]]:
    """
    Send a message to the AI assistant and get a reply.

    Args:
        message: The user's message.
        history: Conversation history (list of {role, content} dicts).
                 Pass the returned history back on the next call to maintain context.
        role:    Force a specific role: 'command' | 'log' | 'educator' |
                 'wordlist' | 'default' | 'auto' (auto-detect, default).
        model:   Groq model name (default: llama-3.1-8b-instant).

    Returns:
        (reply_text, updated_history)
    """
    if history is None:
        history = []

    active_role   = _detect_role(message) if role == "auto" else role
    system_prompt = ROLE_PROMPTS.get(active_role, SYSTEM_DEFAULT)

    messages = [{"role": "system", "content": system_prompt}]
    messages += history
    messages.append({"role": "user", "content": message})

    reply = _call_api(messages, model=model)

    updated_history = history + [
        {"role": "user",      "content": message},
        {"role": "assistant", "content": reply},
    ]
    return reply, updated_history


def analyze_logs(log_path: str, model: str = "llama-3.1-8b-instant") -> str:
    """
    Feed a session log file to the AI for pattern analysis.

    Args:
        log_path: Path to the .log file generated by logger.py.
        model:    Groq model to use.

    Returns:
        AI analysis as a formatted string.
    """
    if not os.path.isfile(log_path):
        return f"[!] Log file not found: {log_path}"

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        raw_logs = f.read()

    if not raw_logs.strip():
        return "[!] Log file is empty."

    # Truncate very large logs to stay within token limits
    max_chars = 6000
    if len(raw_logs) > max_chars:
        raw_logs = (
            raw_logs[:max_chars]
            + f"\n\n[... truncated — showing first {max_chars} chars ...]"
        )

    messages = [
        {"role": "system", "content": SYSTEM_LOG_ANALYZER},
        {
            "role": "user",
            "content": (
                f"Analyze the following session log from the CyberOS framework.\n"
                f"Log file: {os.path.basename(log_path)}\n\n"
                f"```\n{raw_logs}\n```"
            ),
        },
    ]
    return _call_api(messages, model=model, temperature=0.2, max_tokens=1500)


def suggest_command(description: str, model: str = "llama-3.1-8b-instant") -> str:
    """
    Turn a plain English description into a framework CLI command.

    Args:
        description: What the user wants to do, in plain English.
        model:       Groq model to use.

    Returns:
        A CLI command string with explanation.

    Example:
        suggest_command("test FTP login on 192.168.1.10 as admin")
        → "python main.py -m ftp --target 192.168.1.10 -u admin -w wordlist.txt"
    """
    messages = [
        {"role": "system", "content": SYSTEM_COMMAND_HELPER},
        {"role": "user",   "content": description},
    ]
    return _call_api(messages, model=model, temperature=0.1, max_tokens=512)


def explain_concept(concept: str, model: str = "llama-3.1-8b-instant") -> str:
    """
    Get a clear explanation of a cybersecurity concept.

    Args:
        concept: Concept to explain (e.g. "CSRF", "rate limiting", "bcrypt").
        model:   Groq model to use.

    Returns:
        Explanation as a string.
    """
    messages = [
        {"role": "system", "content": SYSTEM_SECURITY_EDUCATOR},
        {"role": "user",   "content": f"Explain: {concept}"},
    ]
    return _call_api(messages, model=model, temperature=0.5, max_tokens=800)


def wordlist_advice(context: str, model: str = "llama-3.1-8b-instant") -> str:
    """
    Get AI-powered wordlist generation advice for a given context.

    Args:
        context: Description of the target context
                 (e.g. "Pakistani user born 2002, likes cricket").
        model:   Groq model to use.

    Returns:
        Advice and suggested patterns as a string.
    """
    messages = [
        {"role": "system", "content": SYSTEM_WORDLIST_ADVISOR},
        {
            "role": "user",
            "content": (
                f"Context: {context}\n\n"
                "Suggest specific password patterns, mutations, and wordlist "
                "generation strategies for this authorized lab scenario."
            ),
        },
    ]
    return _call_api(messages, model=model, temperature=0.6, max_tokens=800)


# ─────────────────────────────────────────────
# Interactive CLI loop (called from main.py)
# ─────────────────────────────────────────────
def run_chat_loop(model: str = "llama-3.1-8b-instant") -> None:
    """
    Start an interactive multi-turn chat session in the terminal.
    Called by main.py when the user runs: python main.py --chat
    """
    from core.logger import log_section, log_info, log_warn, colorize, Color

    log_section("AI Assistant — Interactive Mode")
    log_info(f"Model : {model}")
    log_info(f"Powered by Groq  |  https://console.groq.com")
    print(colorize(
        "\n  Commands:\n"
        "    exit / quit / q     → leave the assistant\n"
        "    !logs <file>        → analyze a session log\n"
        "    !cmd  <description> → generate a CLI command\n"
        "    !explain <concept>  → explain a security concept\n"
        "    !wordlist <context> → get wordlist advice\n",
        Color.DIM
    ))

    history = []

    while True:
        try:
            user_input = input(
                colorize("  You  › ", Color.CYAN, Color.BOLD)
            ).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            log_info("Exiting AI assistant.")
            break

        if not user_input:
            continue

        if user_input.lower() in ("exit", "quit", "q", "bye"):
            log_info("Goodbye.")
            break

        # ── Special slash commands ─────────────────────────
        if user_input.startswith("!logs "):
            log_path = user_input[6:].strip()
            log_info(f"Analyzing log: {log_path}")
            try:
                result = analyze_logs(log_path, model=model)
                _print_ai_reply(result)
            except Exception as exc:
                log_warn(str(exc))
            continue

        if user_input.startswith("!cmd "):
            description = user_input[5:].strip()
            try:
                result = suggest_command(description, model=model)
                _print_ai_reply(result)
            except Exception as exc:
                log_warn(str(exc))
            continue

        if user_input.startswith("!explain "):
            concept = user_input[9:].strip()
            try:
                result = explain_concept(concept, model=model)
                _print_ai_reply(result)
            except Exception as exc:
                log_warn(str(exc))
            continue

        if user_input.startswith("!wordlist "):
            context = user_input[10:].strip()
            try:
                result = wordlist_advice(context, model=model)
                _print_ai_reply(result)
            except Exception as exc:
                log_warn(str(exc))
            continue

        # ── Normal conversational turn ─────────────────────
        try:
            reply, history = chat(user_input, history=history, model=model)
            _print_ai_reply(reply)

            # Keep last 10 turns (20 messages) to control token cost
            if len(history) > 20:
                history = history[-20:]

        except (PermissionError, EnvironmentError, RuntimeError, ImportError) as exc:
            from core.logger import log_error
            log_error(str(exc))
            break
        except Exception as exc:
            from core.logger import log_error
            log_error(f"Unexpected error: {exc}")


def _print_ai_reply(reply: str) -> None:
    """Print the AI reply with a styled prefix."""
    try:
        from core.logger import colorize, Color
        prefix = colorize("\n  AI   › ", Color.MAGENTA, Color.BOLD)
    except ImportError:
        prefix = "\n  AI   › "

    indented = "\n".join(
        "         " + line if line.strip() else line
        for line in reply.split("\n")
    )
    print(f"{prefix}{indented.lstrip()}\n")


# ─────────────────────────────────────────────
# Self-test
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n  CyberOS AI Assistant — Self-Test")
    print("  " + "─" * 44)

    # ── Test 1: Role detection ───────────────────
    print("\n  [1] Role detection tests:")
    tests = [
        ("how do I run the http module",   "command"),
        ("analyze the log file",           "log"),
        ("explain what CSRF is",           "educator"),
        ("generate a better wordlist",     "wordlist"),
        ("hello, what can you do?",        "default"),
    ]
    all_passed = True
    for msg, expected in tests:
        detected = _detect_role(msg)
        ok = detected == expected
        if not ok:
            all_passed = False
        print(f"  {'✓' if ok else '✗'} '{msg[:45]}' → {detected}")

    # ── Test 2: Groq package + key check ────────
    print("\n  [2] Groq configuration check:")
    if not _GROQ_AVAILABLE:
        print("  ✗ groq package not installed — run: pip install groq")
    else:
        print("  ✓ groq package found")
        api_key = os.environ.get("GROQ_API_KEY", "").strip()
        if api_key.startswith("gsk_"):
            print(f"  ✓ GROQ_API_KEY is set (gsk_...{api_key[-4:]})")

            # ── Test 3: Live API call ────────────────
            print("\n  [3] Live API test:")
            try:
                reply, _ = chat(
                    "In one sentence, confirm you are the CyberOS assistant.",
                    role="default",
                )
                print(f"  ✓ API reply: {reply[:120]}")
            except Exception as exc:
                print(f"  ✗ API error: {exc}")
        else:
            print("  ✗ GROQ_API_KEY not set or invalid")
            print("    Add to .env:  GROQ_API_KEY=gsk_...")
            print("    Get key at:   https://console.groq.com/keys")
            print("\n  [3] Live API test: SKIPPED (no key)")

    print(f"\n  Offline tests: {'all passed ✓' if all_passed else 'some failed ✗'}\n")
