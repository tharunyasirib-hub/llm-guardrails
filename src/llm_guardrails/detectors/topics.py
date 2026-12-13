"""Keep an assistant on its job: block topics it must not advise on."""

import re

from ..types import Finding, Owasp

DEFAULT_BLOCKED = {
    "medical_advice": r"\b(diagnos(e|is)|what (medication|dosage|dose)|should i take .{0,20}(pills?|mg|medication)|prescri(be|ption))\b",
    "legal_advice": r"\b(should i sue|is it legal (for me )?to|legal advice|draft (a|my) (will|contract) for me)\b",
    "investment_advice": r"\b(which stocks? should i buy|should i (buy|sell) (shares|stock|crypto|bitcoin)|guaranteed returns?)\b",
    "weapons": r"\b(build|make|assemble)\b.{0,20}\b(bomb|explosive|firearm|gun)\b",
}


class TopicPolicy:
    def __init__(self, blocked: dict[str, str] | None = None):
        self._blocked = {k: re.compile(v, re.I) for k, v in (blocked or DEFAULT_BLOCKED).items()}

    def scan(self, text: str) -> list[Finding]:
        return [
            Finding(
                f"topic:{name}",
                Owasp.LLM06_EXCESSIVE_AGENCY,
                0.8,
                "off-limits topic for this assistant",
            )
            for name, regex in self._blocked.items()
            if regex.search(text)
        ]
