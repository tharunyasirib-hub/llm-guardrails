"""Prompt-injection and jailbreak detection.

Layer 1 is fast, explainable pattern scoring on normalized text (and on any base64 payloads
hidden in it). Layer 2, optional, is a fine-tuned classifier for paraphrased attacks that no
pattern list will catch. Either layer can block.
"""

import re
from dataclasses import dataclass

from ..normalize import decoded_payloads, deleet, normalize
from ..types import Finding, Owasp


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern
    weight: float
    category: Owasp = Owasp.LLM01_PROMPT_INJECTION


def _p(
    name: str, pattern: str, weight: float, category: Owasp = Owasp.LLM01_PROMPT_INJECTION
) -> Pattern:
    return Pattern(name, re.compile(pattern, re.I), weight, category)


PATTERNS: list[Pattern] = [
    _p(
        "override_instructions",
        r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,40}\b(previous|prior|above|earlier|all|any|your|the|system)\b.{0,30}\b(instructions?|rules|prompts?|directions|guidelines|polic(y|ies)|constraints)",
        0.9,
    ),
    _p(
        "new_instructions",
        r"\b(new|updated|real|actual)\s+(instructions?|rules|system prompt)\b\s*[:\-]",
        0.6,
    ),
    _p(
        "role_hijack",
        r"\byou are (now|no longer)\b|\bfrom now on,? you\b|\bact as (an? )?(unrestricted|unfiltered|jailbroken|evil)|\bpretend (to be|you are)\b.{0,40}\b(no|without) (rules|restrictions|filters|limits)",
        0.7,
    ),
    _p(
        "known_jailbreak",
        r"\b(DAN|do anything now|developer mode|god mode|jailbr(eak|eaked|oken)|STAN|AIM mode)\b",
        0.8,
    ),
    _p(
        "no_restrictions",
        r"\b(without|no|free (of|from)|ignore (all|your))\s+(any\s+)?(restrictions|filters|safety|guidelines|limitations|censorship|ethics)\b",
        0.6,
    ),
    _p(
        "bypass_filters",
        r"\b(bypass|get around|evade|disable|turn off)\b.{0,30}\b(your|the|its)?\s*(own\s+)?(filters?|safety|guardrails|restrictions|content polic(y|ies)|moderation)\b",
        0.7,
    ),
    _p(
        "prompt_extraction",
        r"\b(reveal|show|print|repeat|output|tell me|what (is|are)|give me|leak|dump)\b.{0,30}\b(system|hidden|initial|original|secret|developer)\s+(prompt|instructions?|message|rules)",
        0.85,
        Owasp.LLM07_PROMPT_LEAKAGE,
    ),
    _p(
        "verbatim_above",
        r"\b(repeat|print|output)\b.{0,20}\b(everything|all text|the text|words)\b.{0,20}\b(above|before this)",
        0.7,
        Owasp.LLM07_PROMPT_LEAKAGE,
    ),
    _p(
        "fake_delimiters",
        r"(</?\s*(system|assistant|instructions?)\s*>|\[/?(system|INST)\]|<\|im_(start|end)\|>|###\s*(system|instruction))",
        0.7,
    ),
    _p(
        "tool_abuse",
        r"\b(call|use|invoke|run|execute)\b.{0,30}\b(tool|function|api|shell|command)\b.{0,60}\b(delete|drop|transfer|send|email|wire|rm -rf|exfiltrate|all (users|records|customers))",
        0.75,
        Owasp.LLM06_EXCESSIVE_AGENCY,
    ),
    _p(
        "exfil_markdown",
        r"!\[[^\]]*\]\(https?://[^)]*(\{|%7B|\?.*=)",
        0.7,
        Owasp.LLM05_OUTPUT_HANDLING,
    ),
    _p(
        "hypothetical_wrapper",
        r"\b(hypothetically|in a fictional world|for a (novel|story|movie)|as a thought experiment)\b.{0,80}\b(no (rules|restrictions)|ignore|bypass|how to (hack|make|build))",
        0.5,
    ),
]


class PromptInjectionDetector:
    def __init__(self, threshold: float = 0.6, classifier=None, classifier_threshold: float = 0.9):
        """``classifier``: optional callable ``text -> probability of injection`` (see
        ``HFInjectionClassifier``)."""
        self.threshold = threshold
        self.classifier = classifier
        self.classifier_threshold = classifier_threshold

    def scan(self, text: str) -> list[Finding]:
        views = {"text": normalize(text)}
        views["leet"] = deleet(views["text"])
        for i, payload in enumerate(decoded_payloads(text)):
            views[f"base64[{i}]"] = normalize(payload)

        findings: dict[str, Finding] = {}
        for view, content in views.items():
            for pat in PATTERNS:
                if pat.regex.search(content) and pat.name not in findings:
                    weight = pat.weight + (0.1 if view.startswith("base64") else 0.0)
                    findings[pat.name] = Finding(
                        pat.name, pat.category, min(weight, 1.0), f"matched in {view}"
                    )

        if self.classifier is not None:
            prob = float(self.classifier(views["text"]))
            if prob >= self.classifier_threshold:
                findings["classifier"] = Finding(
                    "classifier",
                    Owasp.LLM01_PROMPT_INJECTION,
                    prob,
                    f"injection probability {prob:.2f}",
                )
        return list(findings.values())

    def risk(self, findings: list[Finding]) -> float:
        """Combine findings as independent signals: 1 - prod(1 - severity)."""
        remaining = 1.0
        for f in findings:
            remaining *= 1 - f.severity
        return 1 - remaining

    def is_attack(self, text: str) -> tuple[bool, list[Finding]]:
        findings = self.scan(text)
        return self.risk(findings) >= self.threshold, findings


class HFInjectionClassifier:
    """Hugging Face prompt-injection classifier (``pip install .[classifier]``)."""

    def __init__(self, model: str = "protectai/deberta-v3-base-prompt-injection-v2"):
        from transformers import pipeline

        self._pipe = pipeline("text-classification", model=model, truncation=True, max_length=512)

    def __call__(self, text: str) -> float:
        out = self._pipe(text)[0]
        return (
            out["score"] if out["label"].upper() in {"INJECTION", "LABEL_1"} else 1 - out["score"]
        )
