"""
wordlist/generator.py — Smart password wordlist generator.

Generates candidate passwords from personal information using:
  - Name + year combinations and mutations
  - Leet-speak substitutions
  - Common suffixes and separators
  - Keyboard patterns
  - Date variations
  - Capitalization patterns

Usage:
    from wordlist.generator import generate, load_file, save_wordlist

    # Basic generation
    words = generate("ali", "2002")

    # With extra keywords
    words = generate("ali", "2002", keywords=["lahore", "cricket"])

    # Load from file
    words = load_file("rockyou.txt")

    # Save generated list to file
    save_wordlist(words, "generated.txt")

Direct test:
    python wordlist/generator.py
"""

import os
import itertools
from datetime import datetime


# ─────────────────────────────────────────────
# Common pattern tables
# ─────────────────────────────────────────────

# Suffixes appended to base words
COMMON_SUFFIXES = [
    "", "1", "12", "123", "1234", "12345", "123456",
    "!", "!!", "@", "#", ".", "_",
    "0", "01", "00",
    "786", "007", "999", "111", "000",
]

# Separators tried between word + year
SEPARATORS = ["", "_", "-", ".", "@"]

# Leet-speak substitution map
LEET_MAP = {
    "a": ["a", "4", "@"],
    "e": ["e", "3"],
    "i": ["i", "1", "!"],
    "o": ["o", "0"],
    "s": ["s", "5", "$"],
    "t": ["t", "7"],
    "l": ["l", "1"],
    "g": ["g", "9"],
    "b": ["b", "8"],
    "z": ["z", "2"],
}

# Common password patterns appended regardless of input
UNIVERSAL_PATTERNS = [
    "password", "password1", "password123",
    "admin", "admin123", "admin@123",
    "welcome", "welcome1", "welcome123",
    "login", "login123",
    "qwerty", "qwerty123",
    "abc123", "letmein", "iloveyou",
    "123456", "12345678", "1234567890",
    "111111", "000000", "123123",
    "pass@123", "p@ssword", "p@ssw0rd",
    "pakistan", "pakistan1", "pak123",
]


# ─────────────────────────────────────────────
# Core mutation engine
# ─────────────────────────────────────────────

def _capitalize_variants(word: str) -> list[str]:
    """Return lowercase, Capitalized, UPPER, and camelCase variants."""
    variants = {
        word.lower(),
        word.capitalize(),
        word.upper(),
        word[0].upper() + word[1:].lower() if len(word) > 1 else word.upper(),
    }
    return list(variants)


def _leet_variants(word: str, max_variants: int = 8) -> list[str]:
    """
    Generate leet-speak substitutions for a word.
    Limits output to avoid combinatorial explosion on long words.
    """
    word = word.lower()
    # Build list of options per character
    options = [LEET_MAP.get(ch, [ch]) for ch in word]

    results = set()
    for combo in itertools.product(*options):
        leet = "".join(combo)
        if leet != word:            # skip if identical to original
            results.add(leet)
        if len(results) >= max_variants:
            break

    return list(results)


def _date_variants(year: str) -> list[str]:
    """
    Return date-based variants from a birth year.
    E.g. "2002" → ["2002", "02", "2002!", ...]
    """
    variants = set()
    if not year or not year.isdigit():
        return []

    short = year[-2:]           # e.g. "02"
    variants.update([year, short, year + "!", year + ".", short + "!"])

    # If year looks like YYYY, build full DOB guesses
    if len(year) == 4:
        for month in ["01","06","12"]:
            for day in ["01","15"]:
                variants.add(f"{day}{month}{year}")     # DDMMYYYY
                variants.add(f"{year}{month}{day}")     # YYYYMMDD
                variants.add(f"{day}-{month}-{year}")
                variants.add(f"{day}/{month}/{year}")

    return list(variants)


def _word_year_combos(base: str, year: str) -> list[str]:
    """Combine a base word with year using every separator."""
    combos = []
    short  = year[-2:] if len(year) >= 2 else year
    for sep in SEPARATORS:
        combos += [
            base + sep + year,
            base + sep + short,
            year + sep + base,
            short + sep + base,
        ]
    return combos


def _apply_suffixes(base: str) -> list[str]:
    """Append every common suffix to a base word."""
    return [base + sfx for sfx in COMMON_SUFFIXES]


# ─────────────────────────────────────────────
# Main generator
# ─────────────────────────────────────────────

def generate(
    name:       str,
    year:       str,
    keywords:   list[str] = None,
    leet:       bool      = True,
    universal:  bool      = True,
    max_words:  int       = 5000,
) -> list[str]:
    """
    Generate a targeted password wordlist from personal information.

    Args:
        name:      Target's name or username (e.g. "ali").
        year:      Target's birth year or significant year (e.g. "2002").
        keywords:  Extra keywords (city, club, pet name, etc.).
        leet:      Include leet-speak variants (default True).
        universal: Append universal common passwords (default True).
        max_words: Hard cap on output size (default 5000).

    Returns:
        Deduplicated list of password candidates, shortest first.
    """
    if keywords is None:
        keywords = []

    candidates: set[str] = set()
    bases = [name.lower()] + [k.lower() for k in keywords if k]

    for base in bases:
        # ── Capitalization variants ──────────────────────────
        cap_variants = _capitalize_variants(base)

        # ── Plain word + suffixes ────────────────────────────
        for v in cap_variants:
            candidates.update(_apply_suffixes(v))

        # ── Word + year combos ───────────────────────────────
        candidates.update(_word_year_combos(base, year))
        candidates.update(_word_year_combos(base.capitalize(), year))

        # ── Leet variants ────────────────────────────────────
        if leet:
            for lv in _leet_variants(base):
                candidates.add(lv)
                candidates.update(_apply_suffixes(lv))
                candidates.update(_word_year_combos(lv, year))

        # ── Combined keywords (first two only, to limit size) ──
        for other in bases:
            if other != base:
                combined = base + other
                candidates.update(_apply_suffixes(combined))
                candidates.update(_word_year_combos(combined, year))

    # ── Date-based standalone passwords ─────────────────────
    candidates.update(_date_variants(year))

    # ── Universal common passwords ───────────────────────────
    if universal:
        candidates.update(UNIVERSAL_PATTERNS)

    # ── Clean: remove empty strings, deduplicate, sort ───────
    cleaned = [w for w in candidates if w and len(w) >= 4]

    # Sort: shortest first (faster to hit simple passwords early)
    cleaned.sort(key=lambda w: (len(w), w))

    return cleaned[:max_words]


# ─────────────────────────────────────────────
# File utilities
# ─────────────────────────────────────────────

def load_file(path: str) -> list[str]:
    """
    Load a wordlist from a text file (one password per line).
    Handles encoding errors gracefully (common with rockyou.txt etc.)

    Returns:
        List of non-empty stripped lines.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Wordlist not found: {path}")

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        words = [line.strip() for line in f if line.strip()]

    return words


def save_wordlist(words: list[str], path: str) -> None:
    """
    Save a wordlist to a text file, one password per line.

    Args:
        words: List of passwords to save.
        path:  Output file path.
    """
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(words))
    print(f"[*] Saved {len(words)} passwords → {path}")


def merge_wordlists(*paths: str, deduplicate: bool = True) -> list[str]:
    """
    Merge multiple wordlist files into one list.

    Args:
        *paths:      File paths to merge.
        deduplicate: Remove duplicates across files (default True).

    Returns:
        Combined list of passwords.
    """
    combined = []
    seen     = set()

    for path in paths:
        try:
            words = load_file(path)
            for w in words:
                if not deduplicate or w not in seen:
                    combined.append(w)
                    seen.add(w)
        except FileNotFoundError as e:
            print(f"[!] {e}")

    return combined


# ─────────────────────────────────────────────
# Quick self-test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    from core.logger import setup_logger, log_section, log_info

    setup_logger(disabled=True)

    print("\n  Wordlist Generator — Self Test\n  " + "─" * 44)

    # ── Test 1: Basic generation ─────────────────
    log_section("Basic generation (ali / 2002)")
    words = generate("ali", "2002")
    log_info(f"Generated {len(words)} passwords")
    print("  First 20:")
    for w in words[:20]:
        print(f"    {w}")

    # ── Test 2: With keywords ────────────────────
    log_section("With keywords: lahore, cricket")
    words2 = generate("ali", "2002", keywords=["lahore", "cricket"])
    log_info(f"Generated {len(words2)} passwords")
    print("  Sample:")
    samples = [w for w in words2 if "lahore" in w or "cricket" in w][:10]
    for w in samples:
        print(f"    {w}")

    # ── Test 3: Leet speak ───────────────────────
    log_section("Leet-speak variants for 'admin'")
    leets = _leet_variants("admin")
    for lv in leets:
        print(f"    {lv}")

    # ── Test 4: Date variants ────────────────────
    log_section("Date variants for '2002'")
    dates = _date_variants("2002")
    for d in sorted(dates):
        print(f"    {d}")

    # ── Test 5: Save / load round-trip ──────────
    log_section("Save + load round-trip")
    save_path = "/tmp/test_wordlist.txt"
    save_wordlist(words[:50], save_path)
    loaded = load_file(save_path)
    ok = len(loaded) == 50
    print(f"  {'✓' if ok else '✗'} Saved 50, loaded {len(loaded)}")

    print()
