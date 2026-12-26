#!/usr/bin/env python3
"""اختبارات سريعة: python3 test_hash_identifier.py"""

from hash_identifier import identify


def top(value: str) -> str:
    return identify(value)[0].algorithm


cases = [
    ("5d41402abc4b2a76b9719d911017c592", "MD5"),                       # md5("hello")
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1"),             # sha1("")
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256"),  # sha256("")
    ("$2b$12$" + "a" * 53, "bcrypt"),
    ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG", "Argon2"),
    ("not-a-hash!!", "unknown"),
]

for value, expected in cases:
    got = top(value)
    status = "OK " if got == expected else "FAIL"
    print(f"[{status}] {value[:40]:<42} -> {got} (expected {expected})")
    assert got == expected, value

print("\nall tests passed")
