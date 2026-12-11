"""Local password-policy strength estimation.

The password is analyzed in memory only. It is never saved, logged, sent over
the network, or included in reports.
"""

from __future__ import annotations

import math
import re
from typing import Any

from .common import Colors


COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "password1", "qwerty",
    "abc123", "111111", "123123", "admin", "letmein", "welcome", "monkey",
    "dragon", "football", "iloveyou", "sunshine", "princess", "superman",
    "wifi1234", "internet", "changeme", "default", "router", "admin123",
}

COMMON_WORDS = {
    "password", "wifi", "internet", "router", "admin", "welcome", "hello",
    "love", "family", "school", "computer", "mobile", "afghanistan",
    "kabul", "football", "cricket", "summer", "winter", "spring", "autumn",
}

KEYBOARD_SEQUENCES = [
    "qwerty", "asdf", "zxcv", "12345", "54321", "abcd", "dcba",
]


def _character_pool(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9\s]", password):
        pool += 33
    if re.search(r"\s", password):
        pool += 1
    # Non-Latin scripts add variety; use a conservative estimate.
    if re.search(r"[^\x00-\x7f]", password):
        pool += 40
    return max(pool, 1)


def check_password_strength(password: str) -> dict[str, Any]:
    if not password:
        return {
            "score": 0,
            "rating": "Empty",
            "length": 0,
            "estimated_entropy_bits": 0,
            "issues": ["Password is empty."],
            "recommendations": ["Use a unique passphrase of at least 16 characters."],
        }

    lowered = password.lower()
    issues: list[str] = []
    recommendations: list[str] = []
    score = 0

    length = len(password)
    if length >= 20:
        score += 40
    elif length >= 16:
        score += 35
    elif length >= 12:
        score += 27
    elif length >= 10:
        score += 20
    elif length >= 8:
        score += 13
    else:
        score += max(0, length)
        issues.append("Password is shorter than 8 characters.")
        recommendations.append("Use at least 16 characters for WiFi and router administration.")

    classes = {
        "lowercase": bool(re.search(r"[a-z]", password)),
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^A-Za-z0-9\s]", password)),
        "non_latin": bool(re.search(r"[^\x00-\x7f]", password)),
    }
    score += min(25, sum(classes.values()) * 6)
    if sum(classes.values()) < 3:
        issues.append("Password uses few character types.")
        recommendations.append("Mix words with numbers and symbols, or use a longer passphrase.")

    pool = _character_pool(password)
    entropy = length * math.log2(pool)

    if lowered in COMMON_PASSWORDS:
        score = min(score, 5)
        entropy = min(entropy, 10)
        issues.append("This is a very common password.")
    elif any(common in lowered for common in COMMON_PASSWORDS if len(common) >= 6):
        score -= 18
        entropy -= 15
        issues.append("Password contains a common password pattern.")

    found_words = sorted(word for word in COMMON_WORDS if word in lowered)
    if found_words:
        score -= min(15, len(found_words) * 6)
        entropy -= min(12, len(found_words) * 4)
        issues.append("Password contains predictable word(s): " + ", ".join(found_words))

    if any(sequence in lowered for sequence in KEYBOARD_SEQUENCES):
        score -= 12
        entropy -= 10
        issues.append("Password contains a keyboard or number sequence.")
        recommendations.append("Avoid sequences such as qwerty, abcd, or 12345.")

    if re.search(r"(.)\1{2,}", password):
        score -= 10
        entropy -= 8
        issues.append("Password contains repeated characters.")

    if re.fullmatch(r"\d+", password):
        score -= 20
        entropy -= 15
        issues.append("Password contains digits only.")
        recommendations.append("Do not use a phone number, date, or PIN as a WiFi password.")

    if re.search(r"(19|20)\d{2}", password):
        score -= 6
        issues.append("Password appears to contain a year/date pattern.")

    unique_ratio = len(set(password)) / length
    if unique_ratio < 0.45 and length >= 8:
        score -= 8
        entropy -= 6
        issues.append("Password has low character variety.")

    entropy = max(0, round(entropy, 1))
    if entropy >= 90:
        score += 25
    elif entropy >= 70:
        score += 20
    elif entropy >= 50:
        score += 14
    elif entropy >= 35:
        score += 8

    score = max(0, min(100, int(round(score))))
    rating = (
        "Excellent" if score >= 85 else
        "Strong" if score >= 70 else
        "Moderate" if score >= 50 else
        "Weak" if score >= 30 else
        "Very weak"
    )

    if length < 16:
        recommendations.append("For WiFi, prefer a passphrase of 16 or more characters.")
    recommendations.extend(
        [
            "Use a unique password; do not reuse email or banking passwords.",
            "Store it in a trusted password manager or a safe offline place.",
            "Change the router administrator password separately from the WiFi password.",
        ]
    )

    return {
        "score": score,
        "rating": rating,
        "length": length,
        "character_classes": classes,
        "estimated_entropy_bits": entropy,
        "issues": issues,
        "recommendations": list(dict.fromkeys(recommendations)),
        "privacy": "Password was analyzed locally and was not saved or transmitted.",
    }


def display_password_result(result: dict[str, Any]) -> None:
    color = Colors.GREEN if result["score"] >= 70 else Colors.YELLOW if result["score"] >= 50 else Colors.RED
    print(f"\nPassword strength: {color}{Colors.BOLD}{result['score']}/100 — {result['rating']}{Colors.RESET}")
    print(f"Length: {result['length']} characters")
    print(f"Estimated entropy: {result['estimated_entropy_bits']} bits")
    if result["issues"]:
        print(f"\n{Colors.BOLD}Issues:{Colors.RESET}")
        for issue in result["issues"]:
            print(f"  - {issue}")
    print(f"\n{Colors.BOLD}Recommendations:{Colors.RESET}")
    for recommendation in result["recommendations"]:
        print(f"  - {recommendation}")
    print(f"\n{Colors.CYAN}{result['privacy']}{Colors.RESET}")


def password_risk_flags(password: str, ssid: str | None = None) -> dict[str, Any]:
    """Return boolean risk categories without returning the password itself.

    Used by the credential auditor for aggregate reporting. The returned
    dictionary contains only categories/counts, never password material.
    """
    lowered = (password or "").lower()
    classes = {
        "lowercase": bool(re.search(r"[a-z]", password or "")),
        "uppercase": bool(re.search(r"[A-Z]", password or "")),
        "digits": bool(re.search(r"\d", password or "")),
        "symbols": bool(re.search(r"[^A-Za-z0-9\s]", password or "")),
        "non_latin": bool(re.search(r"[^\x00-\x7f]", password or "")),
    }
    ssid_token = re.sub(r"[^a-z0-9]", "", (ssid or "").lower())
    normalized = re.sub(r"[^a-z0-9]", "", lowered)
    return {
        "common_password": lowered in COMMON_PASSWORDS
        or any(common in lowered for common in COMMON_PASSWORDS if len(common) >= 6),
        "common_word": any(word in lowered for word in COMMON_WORDS),
        "ssid_derived": bool(ssid_token and len(ssid_token) >= 3 and ssid_token in normalized),
        "keyboard_sequence": any(sequence in lowered for sequence in KEYBOARD_SEQUENCES),
        "repeated_characters": bool(re.search(r"(.)\1{2,}", password or "")),
        "digits_only": bool(re.fullmatch(r"\d+", password or "")),
        "date_or_phone_like": bool(
            re.search(r"(19|20)\d{2}", password or "")
            or re.fullmatch(r"\+?\d[\d\s-]{6,}\d", password or "")
        ),
        "character_classes": classes,
        "character_class_count": sum(classes.values()),
    }
