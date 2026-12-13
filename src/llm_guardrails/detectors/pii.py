"""PII and secret redaction before text reaches an LLM (or leaves one).

Placeholders are numbered per entity (``<EMAIL_1>``) and the mapping is returned, so a trusted
service can restore values in the final reply if it needs to. Uses Microsoft Presidio when
installed (names, addresses and more); otherwise high-precision regexes.
"""

import re
from collections.abc import Callable

from ..types import Finding, Owasp


def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


# (entity, regex, optional validator) — order matters: more specific first
RULES: list[tuple[str, re.Pattern, Callable[[str], bool] | None]] = [
    ("AWS_KEY", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), None),
    (
        "API_KEY",
        re.compile(
            r"\b(sk-[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"
        ),
        None,
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        None,
    ),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), None),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ \-]?){13,19}\b"), _luhn_ok),
    ("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    (
        "PHONE",
        re.compile(r"(?<!\w)(?:\+?1[ .\-]?)?\(?\d{3}\)?[ .\-]?\d{3}[ .\-]?\d{4}(?!\w)"),
        None,
    ),
    (
        "IP_ADDRESS",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        None,
    ),
]
SECRET_ENTITIES = {"AWS_KEY", "API_KEY", "JWT"}


class PIIRedactor:
    def __init__(self, use_presidio: bool | None = None, entities: set[str] | None = None):
        self.entities = entities
        self._presidio = None
        if use_presidio is not False:
            try:
                from presidio_analyzer import AnalyzerEngine

                self._presidio = AnalyzerEngine()
            except Exception:
                if use_presidio:
                    raise

    def _spans(self, text: str) -> list[tuple[int, int, str]]:
        spans: list[tuple[int, int, str]] = []
        for entity, regex, validate in RULES:
            for m in regex.finditer(text):
                if validate is None or validate(m.group(0)):
                    spans.append((m.start(), m.end(), entity))
        if self._presidio is not None:
            for r in self._presidio.analyze(text=text, language="en"):
                if r.score >= 0.6:
                    spans.append((r.start, r.end, r.entity_type))
        if self.entities is not None:
            spans = [s for s in spans if s[2] in self.entities]
        # keep the earliest, longest span when they overlap
        spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
        merged: list[tuple[int, int, str]] = []
        for s in spans:
            if not merged or s[0] >= merged[-1][1]:
                merged.append(s)
        return merged

    def redact(self, text: str) -> tuple[str, dict[str, str], list[Finding]]:
        mapping: dict[str, str] = {}
        seen: dict[tuple[str, str], str] = {}
        counters: dict[str, int] = {}
        out, last = [], 0
        findings: list[Finding] = []
        for start, end, entity in self._spans(text):
            value = text[start:end]
            key = (entity, value)
            if key not in seen:
                counters[entity] = counters.get(entity, 0) + 1
                seen[key] = f"<{entity}_{counters[entity]}>"
                mapping[seen[key]] = value
                severity = 0.9 if entity in SECRET_ENTITIES else 0.5
                findings.append(
                    Finding(f"pii:{entity.lower()}", Owasp.LLM02_SENSITIVE_INFO, severity)
                )
            out.append(text[last:start])
            out.append(seen[key])
            last = end
        out.append(text[last:])
        return "".join(out), mapping, findings

    @staticmethod
    def restore(text: str, mapping: dict[str, str]) -> str:
        for placeholder, value in mapping.items():
            text = text.replace(placeholder, value)
        return text
