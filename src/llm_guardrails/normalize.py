"""Undo common obfuscations before detection, so attacks can't hide behind formatting."""

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
# Cyrillic and Greek letters that look like Latin ones
HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "І": "I",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Х": "X",
        "Ι": "I",
        "ο": "o",
        "α": "a",
    }
)
LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_B64 = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}")
_SPACED = re.compile(r"\b(?:[A-Za-z][\s.\-_]){4,}[A-Za-z]\b")


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(HOMOGLYPHS)
    # "i g n o r e" / "i.g.n.o.r.e" -> "ignore"
    text = _SPACED.sub(lambda m: re.sub(r"[\s.\-_]", "", m.group(0)), text)
    return re.sub(r"\s+", " ", text).strip()


def deleet(text: str) -> str:
    return text.translate(LEET)


def decoded_payloads(text: str) -> list[str]:
    """Decode base64-looking substrings that turn out to be readable text."""
    out = []
    for match in _B64.findall(text):
        try:
            raw = base64.b64decode(match + "=" * (-len(match) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.9:
            out.append(decoded)
    return out
