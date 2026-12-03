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

# Quick test - we'll replace this with the real menu later
if __name__ == "__main__":
    common = load_common_passwords(COMMON_PASSWORDS_FILE)
    print(f"Loaded {len(common)} common passwords")

    test = getpass.getpass("Enter a test password: ")
    print("Character types:", check_characters(test))
    print("Warnings:")
    for warning in check_patterns(test, common):
        print(" -", warning)