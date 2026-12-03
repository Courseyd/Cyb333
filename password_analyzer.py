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


# Quick test - we'll replace this with the real menu later
if __name__ == "__main__":
    common = load_common_passwords(COMMON_PASSWORDS_FILE)
    print(f"Loaded {len(common)} common passwords")

    test = getpass.getpass("Enter a test password: ")
    print("In common list:", test.lower() in common)
    print("Character types:", check_characters(test))