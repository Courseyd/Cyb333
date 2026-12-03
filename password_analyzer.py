"""
Password Strength Analyzer
CYB333 Security Automation - Final Project
Author: Destiny Coursey

Checks password strength against common attack patterns and
NIST SP 800-63B guidance. Passwords are never saved or logged.
"""

import getpass   # hides password input while typing
import math      # used for entropy / crack time math
import os        # used to build file paths
import re        # regular expressions for pattern matching
import argparse  # command-line options like --file
import csv       # writing the batch report

# Path to the common password list (same folder as this script)
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
COMMON_PASSWORDS_FILE = os.path.join(SCRIPT_DIR, "common_passwords.txt")

# NIST SP 800-63B recommends at least 8 characters, longer is better
MIN_LENGTH = 8
GOOD_LENGTH = 12


def load_common_passwords(filepath):
    """Load the breached password list into a set for fast lookups."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
            return {line.strip().lower() for line in file if line.strip()}
    except FileNotFoundError:
        print(f"Warning: {filepath} not found. Common password check skipped.")
        return set()


def check_characters(password):
    """Check which character types the password uses."""
    return {
        "lowercase": any(char.islower() for char in password),
        "uppercase": any(char.isupper() for char in password),
        "number": any(char.isdigit() for char in password),
        "symbol": any(not char.isalnum() for char in password),
    }

# Keyboard rows and character runs attackers try first
SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

# Common character swaps (leetspeak) people use to "disguise" words
LEET_MAP = {
    "@": "a", "4": "a",
    "3": "e",
    "1": "i", "!": "i",
    "0": "o",
    "$": "s", "5": "s",
    "7": "t",
}


def has_sequence(password, length=3):
    """Return True if the password has 3+ characters in a row from a known sequence."""
    lowered = password.lower()
    for seq in SEQUENCES:
        for text in (seq, seq[::-1]):  # check forward and backward
            for i in range(len(text) - length + 1):
                if text[i:i + length] in lowered:
                    return True
    return False


def has_repeats(password):
    """Return True if the same character repeats 3+ times in a row (like 'aaa')."""
    return re.search(r"(.)\1{2,}", password) is not None


def undo_leetspeak(password):
    """Swap leetspeak characters back to letters (P@ssw0rd -> password)."""
    return "".join(LEET_MAP.get(char, char) for char in password.lower())


def check_patterns(password, common_passwords):
    """Run all attack pattern checks and return a list of warnings."""
    warnings = []
    lowered = password.lower()
    unleet = undo_leetspeak(password)

    if lowered in common_passwords:
        warnings.append("This is a commonly breached password.")
    elif unleet in common_passwords:
        warnings.append("This is a common password with simple character swaps.")

       # Strip numbers/symbols off the end BEFORE undoing leetspeak,
    # otherwise a trailing "!" becomes "i" (Summer2024! -> summer)
    stripped = re.sub(r"[\d\W_]+$", "", lowered)
    base_word = undo_leetspeak(stripped)
    if stripped != lowered and base_word in common_passwords:
        warnings.append(f"Built from a common word ('{base_word}') plus numbers or symbols.")

    if has_sequence(password):
        warnings.append("Contains a predictable sequence (like abc, 123, or qwerty).")
    if has_repeats(password):
        warnings.append("Contains repeated characters (like aaa).")
    if re.search(r"(19|20)\d{2}", password):
        warnings.append("Contains a year, which is easy to guess.")

    return warnings

# Assume an offline attacker with a GPU rig guessing 10 billion passwords per second
GUESSES_PER_SECOND = 10_000_000_000

# How many possible characters each type adds to the "pool"
CHARSET_SIZES = {"lowercase": 26, "uppercase": 26, "number": 10, "symbol": 33}

STRENGTH_LABELS = ["Very Weak", "Weak", "Fair", "Good", "Strong"]


def estimate_entropy(password, char_types):
    """Estimate entropy in bits: length x log2(pool size)."""
    pool = sum(CHARSET_SIZES[t] for t, used in char_types.items() if used)
    if pool == 0:
        return 0
    return len(password) * math.log2(pool)


def estimate_crack_seconds(entropy, warnings):
    """Estimate average seconds to brute force. Each weakness knocks off 10 bits."""
    effective_bits = max(entropy - 10 * len(warnings), 0)
    return (2 ** effective_bits) / 2 / GUESSES_PER_SECOND  # average = half the guesses


def format_crack_time(seconds):
    """Turn seconds into a readable time like '3 days' or '450 years'."""
    if seconds < 1:
        return "less than a second"
    units = [("seconds", 60), ("minutes", 60), ("hours", 24), ("days", 365), ("years", 100)]
    for unit, size in units:
        if seconds < size:
            return f"{seconds:.0f} {unit}"
        seconds /= size
    if seconds >= 1_000_000:
        return "over a million centuries"
    return f"{seconds:,.0f} centuries"


def analyze_password(password, common_passwords):
    """Run every check and return the full result as a dictionary."""
    char_types = check_characters(password)
    warnings = check_patterns(password, common_passwords)
    entropy = estimate_entropy(password, char_types)
    is_common = (password.lower() in common_passwords
                 or undo_leetspeak(password) in common_passwords)

    # Scoring: length matters most (NIST SP 800-63B), then variety and entropy
    score = 0
    if len(password) >= 16:
        score += 3
    elif len(password) >= GOOD_LENGTH:
        score += 2
    elif len(password) >= MIN_LENGTH:
        score += 1
    if sum(char_types.values()) >= 3:
        score += 1
    if entropy >= 60:
        score += 1
    score -= len(warnings)  # each attack pattern costs a point

    # Breached or too short = automatic Very Weak
    if is_common or len(password) < MIN_LENGTH:
        score = 0
    score = max(0, min(score, 4))

    if is_common:
        crack_time = "instantly (it's on breach lists)"
    else:
        crack_time = format_crack_time(estimate_crack_seconds(entropy, warnings))

    # Build specific tips based on what failed
    tips = []
    if len(password) < GOOD_LENGTH:
        tips.append("Make it longer. Aim for 12+ characters, or use a passphrase of random words.")
    missing = [t for t, used in char_types.items() if not used]
    if missing and len(password) < 16:
        tips.append("Add more character types: " + ", ".join(missing) + ".")
    if is_common:
        tips.append("Pick something new. This password shows up in breach lists.")
    elif warnings:
        tips.append("Avoid common words, keyboard patterns, repeated characters, and years.")

    return {
        "length": len(password),
        "score": score,
        "strength": STRENGTH_LABELS[score],
        "entropy": round(entropy, 1),
        "crack_time": crack_time,
        "warnings": warnings,
        "tips": tips,
    }


def print_report(result):
    """Print the analysis results. Never prints the password itself."""
    print("\n--- Password Analysis ---")
    print(f"Length:     {result['length']} characters")
    print(f"Strength:   {result['strength']} ({result['score']}/4)")
    print(f"Entropy:    {result['entropy']} bits")
    print(f"Crack time: {result['crack_time']}")
    if result["warnings"]:
        print("\nWarnings:")
        for warning in result["warnings"]:
            print(f"  - {warning}")
    if result["tips"]:
        print("\nTips:")
        for tip in result["tips"]:
            print(f"  - {tip}")
    print()

def mask_password(password):
    """Hide a password for the CSV report (password -> p*******)."""
    if len(password) <= 1:
        return "*"
    return password[0] + "*" * (len(password) - 1)


def run_interactive(common_passwords):
    """Check passwords one at a time. Input is hidden and nothing is saved."""
    print("Password Strength Analyzer")
    print("Press Enter on a blank line (or Ctrl+C) to quit.")
    while True:
        try:
            password = getpass.getpass("\nEnter a password to check: ")
        except KeyboardInterrupt:
            print("\nGoodbye!")
            break
        if not password:
            print("Goodbye!")
            break
        print_report(analyze_password(password, common_passwords))


def run_batch(input_file, output_file, common_passwords):
    """Check every password in a file and save results to a CSV report.
    The CSV only stores a masked version, never the real password."""
    try:
        with open(input_file, "r", encoding="utf-8", errors="ignore") as file:
            passwords = [line.rstrip("\n") for line in file if line.strip()]
    except FileNotFoundError:
        print(f"Error: {input_file} not found.")
        return

    with open(output_file, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["id", "masked_password", "length", "strength",
                         "score", "entropy_bits", "crack_time", "warnings"])
        for number, password in enumerate(passwords, start=1):
            result = analyze_password(password, common_passwords)
            writer.writerow([
                number,
                mask_password(password),
                result["length"],
                result["strength"],
                result["score"],
                result["entropy"],
                result["crack_time"],
                "; ".join(result["warnings"]),
            ])
            # Show progress in the terminal (masked, never the real password)
            print(f"{number:>3}. {mask_password(password):<30} {result['strength']}")

    print(f"\nChecked {len(passwords)} passwords. Report saved to {output_file}")


def main():
    """Read command-line options and run interactive or batch mode."""
    parser = argparse.ArgumentParser(
        description="Check password strength against common attack patterns (NIST SP 800-63B)."
    )
    parser.add_argument("--file", help="text file of test passwords, one per line (batch mode)")
    parser.add_argument("--out", default="password_report.csv",
                        help="CSV file for batch results (default: password_report.csv)")
    args = parser.parse_args()

    common = load_common_passwords(COMMON_PASSWORDS_FILE)
    if args.file:
        run_batch(args.file, args.out, common)
    else:
        run_interactive(common)


if __name__ == "__main__":
    main()