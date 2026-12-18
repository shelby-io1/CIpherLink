"""Classical cipher demonstrations. Never use these to secure real data."""

import string

ALPHABET = string.ascii_uppercase


def _caesar(text: str, shift: int) -> str:
    result = []
    for char in text:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)


def _vigenere(text: str, key: str, direction: int) -> str:
    key = "".join(c for c in key.upper() if c in ALPHABET)
    if not key:
        raise ValueError("Vigenère key must contain at least one English letter.")
    result, index = [], 0
    for char in text:
        if char.isascii() and char.isalpha():
            shift = ALPHABET.index(key[index % len(key)]) * direction
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
            index += 1
        else:
            result.append(char)
    return "".join(result)


def encrypt(text: str, method: str, key: str) -> str:
    if method == "Caesar":
        try:
            return _caesar(text, int(key))
        except ValueError as exc:
            raise ValueError("Caesar shift must be an integer.") from exc
    return _vigenere(text, key, 1)


def decrypt(text: str, method: str, key: str) -> str:
    if method == "Caesar":
        try:
            return _caesar(text, -int(key))
        except ValueError as exc:
            raise ValueError("Caesar shift must be an integer.") from exc
    return _vigenere(text, key, -1)
