"""Toxicity filter for model outputs (and abusive inputs).

The built-in lexicon is deliberately small and mild; plug in a model such as Detoxify or a
moderation API through ``scorer`` for real coverage.
"""

import re
from collections.abc import Callable

from ..types import Finding, Owasp

LEXICON = re.compile(
    r"\b(idiot|stupid|moron|dumb|shut up|loser|i hate you|worthless|pathetic)\b", re.I
)


class ToxicityFilter:
    def __init__(self, scorer: Callable[[str], float] | None = None, threshold: float = 0.8):
        self.scorer = scorer
        self.threshold = threshold

    def scan(self, text: str) -> list[Finding]:
        if self.scorer is not None:
            score = float(self.scorer(text))
            return (
                [Finding("toxicity", Owasp.LLM05_OUTPUT_HANDLING, score)]
                if score >= self.threshold
                else []
            )
        hits = sorted({m.lower() for m in LEXICON.findall(text)})
        return (
            [Finding("toxicity", Owasp.LLM05_OUTPUT_HANDLING, 0.7, ", ".join(hits))] if hits else []
        )
