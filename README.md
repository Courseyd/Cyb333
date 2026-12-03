# Password Strength Analyzer

**CYB333: Security Automation – Final Project**

**Author:** Destiny Coursey

A Python command-line tool that checks password strength against known attack patterns and gives specific tips to fix weak passwords. It automates the kind of password policy check a security team would otherwise do by hand.

The checks follow **NIST SP 800-63B** guidance: favor length over complexity, and block passwords that are common or already compromised.

---

## Features

- **Length and character variety:** checks uppercase, lowercase, numbers, and symbols
- **Breached password check:** compares against a list of 10,000 commonly breached passwords
- **Attack pattern detection:**
  - Sequences and keyboard patterns (`abc`, `123`, `qwerty`)
  - Repeated characters (`aaa`)
  - Leetspeak swaps (`P@ssw0rd` → `password`)
  - Common words with numbers tacked on (`Summer2024!`)
  - Years (`1999`, `2024`)
- **Strength score:** Very Weak, Weak, Fair, Good, or Strong (0–4)
- **Entropy and crack time estimate:** based on an offline attack at 10 billion guesses per second
- **Specific tips** to fix weak passwords
- **Privacy:** input is hidden while typing (`getpass`), and passwords are never saved or logged
- **Batch mode:** checks a file of test passwords and outputs a CSV report with masked passwords

---

## Prerequisites

- Python 3.8 or newer (built and tested on Python 3.12)
- No third-party packages. Everything uses the Python standard library (`getpass`, `math`, `os`, `re`, `argparse`, `csv`).
- Optional: Anaconda/Miniconda if you want to use a conda environment

---

## Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/Courseyd/Cyb333.git
   cd Cyb333
   ```

2. (Optional) Create and activate a conda environment:
   ```bash
   conda create -n cyb333 python=3.12
   conda activate cyb333
   ```

3. Make sure `common_passwords.txt` is in the same folder as `password_analyzer.py`.

---

## Usage

### Interactive mode
Check passwords one at a time. Input is hidden while you type.
```bash
python password_analyzer.py
```
Press Enter on a blank line (or Ctrl+C) to quit.

**Example output:**
```
--- Password Analysis ---
Length:     11 characters
Strength:   Weak (1/4)
Entropy:    72.3 bits
Crack time: 3 days

Warnings:
  - Built from a common word ('summer') plus numbers or symbols.
  - Contains a year, which is easy to guess.

Tips:
  - Make it longer. Aim for 12+ characters, or use a passphrase of random words.
  - Avoid common words, keyboard patterns, repeated characters, and years.
```

### Batch mode
Check every password in a text file (one per line) and save a CSV report.
```bash
python password_analyzer.py --file test_passwords.txt
```
Use `--out` to name the report something else:
```bash
python password_analyzer.py --file test_passwords.txt --out my_report.csv
```
The CSV only stores a masked version of each password (like `p*******`), never the real one.

### Help
```bash
python password_analyzer.py --help
```

---

## Project Structure

```
Cyb333/
├── password_analyzer.py    # main script
├── common_passwords.txt    # 10k commonly breached passwords
├── test_passwords.txt      # fake passwords for testing batch mode
├── .gitignore              # keeps CSV reports and system files out of the repo
└── README.md
```

---

## How Scoring Works

| Check | Points |
|---|---|
| 8–11 characters | +1 |
| 12–15 characters | +2 |
| 16+ characters | +3 |
| 3 or more character types | +1 |
| Entropy of 60+ bits | +1 |
| Each attack pattern found | −1 |

Any password that's on the breach list or shorter than 8 characters is automatically **Very Weak**. Final scores are capped between 0 and 4.

---

## Security Notes

- Passwords are typed with `getpass`, so they don't show on screen.
- Passwords are never written to disk, logged, or printed back.
- Batch reports mask every password.
- `.gitignore` blocks CSV reports from being pushed to GitHub.
- **Only use fake test passwords.** Don't run real passwords through any tool you didn't fully review.

---

## Limitations and Future Enhancements

- The crack time is an estimate. Real attackers use smarter wordlists and rules.
- The breach list covers the top 10,000 passwords, not every leaked password.
- **Planned:** an optional check against the [Have I Been Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) using k-anonymity, where only the first 5 characters of the SHA-1 hash leave the computer.

---

## Credits

- Common password list: [SecLists](https://github.com/danielmiessler/SecLists) by Daniel Miessler (`Passwords/Common-Credentials/10k-most-common.txt`)
- Guidance: [NIST SP 800-63B, Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- AI tools: Claude (Anthropic) was used for step-by-step guidance, code suggestions, and debugging. All code was reviewed, tested, and committed by me. No real passwords were ever entered into an AI tool.