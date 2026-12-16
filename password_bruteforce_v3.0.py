#!/usr/bin/env python3
"""Offline login-hardening audit.

This tool does not contact authentication services or attempt credentials.
"""

import argparse
import math
import string
from getpass import getpass


def password_space_size(password: str) -> int:
    size = 0
    if any(character in string.ascii_lowercase for character in password):
        size += 26
    if any(character in string.ascii_uppercase for character in password):
        size += 26
    if any(character in string.digits for character in password):
        size += 10
    if any(character in string.punctuation for character in password):
        size += len(string.punctuation)
    if any(character.isspace() for character in password):
        size += 1
    if any(not character.isascii() for character in password):
        size += 128
    return max(size, 1)


def estimated_entropy(password: str) -> float:
    return len(password) * math.log2(password_space_size(password))


def audit_password(password: str) -> list[str]:
    findings = []

    if len(password) < 14:
        findings.append("Use at least 14 characters.")
    else:
        findings.append("Length meets the recommended 14-character minimum.")

    entropy = estimated_entropy(password)
    if entropy < 60:
        findings.append(f"Estimated character-based entropy is low ({entropy:.1f} bits).")
    else:
        findings.append(f"Estimated character-based entropy is reasonable ({entropy:.1f} bits).")

    lowered = password.lower()
    common_markers = ("password", "qwerty", "admin", "welcome", "123456")
    if any(marker in lowered for marker in common_markers):
        findings.append("Avoid common words or predictable patterns.")

    return findings


def audit_lockout(attempt_limit: int, window_seconds: int, lockout_seconds: int) -> list[str]:
    findings = []

    if attempt_limit > 10:
        findings.append("Set a lower failed-attempt limit (10 or fewer is recommended).")
    else:
        findings.append("Failed-attempt limit is within a conservative range.")

    if lockout_seconds < 900:
        findings.append("Use a lockout of at least 15 minutes after repeated failures.")
    else:
        findings.append("Temporary lockout duration meets the 15-minute minimum.")

    if window_seconds < 900:
        findings.append("Count failures over at least a 15-minute window.")
    else:
        findings.append("Failure window meets the 15-minute minimum.")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit login hardening offline")
    parser.add_argument("--attempt-limit", type=int, default=5)
    parser.add_argument("--window-seconds", type=int, default=900)
    parser.add_argument("--lockout-seconds", type=int, default=900)
    args = parser.parse_args()

    if args.attempt_limit < 1 or args.window_seconds < 1 or args.lockout_seconds < 1:
        parser.error("attempt, window, and lockout values must be positive")

    password = getpass("Enter a test password (it will not be sent or printed): ")
    print("\nPassword-policy findings:")
    for finding in audit_password(password):
        print(f"- {finding}")

    print("\nLockout-policy findings:")
    for finding in audit_lockout(
        args.attempt_limit,
        args.window_seconds,
        args.lockout_seconds,
    ):
        print(f"- {finding}")

    print("\nRecommended controls:")
    print("- Require MFA for account recovery and privileged users.")
    print("- Rate-limit by account and network, while detecting distributed attempts.")
    print("- Use Argon2id, scrypt, or bcrypt for password storage.")
    print("- Notify users of unusual sign-in attempts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
