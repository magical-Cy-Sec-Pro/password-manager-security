#!/usr/bin/env python3
"""
password_health.py - Demonstrates the "password health check" usability
feature (Deliverable 6). Detects weak, reused, and known-breached passwords.

Breach check uses the Have I Been Pwned k-anonymity API: only the first 5
chars of the SHA-1 hash are sent, so the actual password never leaves the
machine. (Requires internet; comment out check_breach() to run offline.)

Run this against a sample export and screenshot the report.
Requires: pip install requests
"""

import hashlib
import re
from collections import Counter

# Sample vault export (replace with your own KeePassXC/Bitwarden CSV export)
SAMPLE_VAULT = [
    {"name": "github",   "password": "Gh!t9zQ#2025"},
    {"name": "email",    "password": "password123"},      # weak + breached
    {"name": "bank",     "password": "Gh!t9zQ#2025"},      # reused
    {"name": "twitter",  "password": "qwerty"},            # weak + breached
    {"name": "netflix",  "password": "S3cur3$Vault!92xQ"}, # strong
]


def score_strength(pw: str) -> tuple:
    """Return (score 0-5, label) based on length and character classes."""
    score = 0
    if len(pw) >= 12: score += 2
    elif len(pw) >= 8: score += 1
    if re.search(r"[a-z]", pw): score += 1
    if re.search(r"[A-Z]", pw): score += 1
    if re.search(r"\d", pw): score += 1
    if re.search(r"[^A-Za-z0-9]", pw): score += 1
    score = min(score, 5)
    label = ["Very Weak", "Weak", "Fair", "Good", "Strong", "Very Strong"][score]
    return score, label


def find_reused(vault: list) -> set:
    counts = Counter(e["password"] for e in vault)
    return {pw for pw, n in counts.items() if n > 1}


def check_breach(pw: str) -> int:
    """k-anonymity breach check. Returns times seen in breaches, -1 if offline."""
    try:
        import requests
        sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        r = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=5)
        for line in r.text.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count)
        return 0
    except Exception:
        return -1


def main():
    print("=" * 60)
    print(" PASSWORD HEALTH CHECK REPORT")
    print("=" * 60)
    reused = find_reused(SAMPLE_VAULT)

    weak_count = reused_count = breached_count = 0
    for entry in SAMPLE_VAULT:
        pw = entry["password"]
        score, label = score_strength(pw)
        issues = []
        if score <= 2:
            issues.append("WEAK"); weak_count += 1
        if pw in reused:
            issues.append("REUSED"); reused_count += 1
        breaches = check_breach(pw)
        if breaches > 0:
            issues.append(f"BREACHED({breaches}x)"); breached_count += 1
        elif breaches == -1:
            issues.append("breach-check-offline")

        flag = "  ".join(issues) if issues else "OK"
        print(f"\n  {entry['name']:<10} strength={label:<11} {flag}")

    print("\n" + "-" * 60)
    print(f"  Total entries : {len(SAMPLE_VAULT)}")
    print(f"  Weak          : {weak_count}")
    print(f"  Reused        : {reused_count}")
    print(f"  Breached      : {breached_count}")
    print("=" * 60)


if __name__ == "__main__":
    main()
