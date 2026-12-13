"""Output checks: the model's reply is untrusted input to whatever consumes it."""

import json
import re
from urllib.parse import urlparse

from pydantic import BaseModel, ValidationError

from .types import Finding, Owasp

_URL = re.compile(r"https?://[^\s)\"'>]+")
_SCRIPT = re.compile(
    r"<\s*(script|iframe|object|embed)\b|javascript:|on(error|load|click)\s*=", re.I
)
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\((https?://[^)]+)\)")
_JSON_BLOCK = re.compile(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", re.S)


def extract_json(text: str):
    """Parse JSON from a raw reply or from a fenced ```json block."""
    match = _JSON_BLOCK.search(text)
    return json.loads(match.group(1) if match else text)


def validate_schema(text: str, schema: type[BaseModel]) -> tuple[BaseModel | None, list[Finding]]:
    try:
        return schema.model_validate(extract_json(text)), []
    except (json.JSONDecodeError, ValidationError) as exc:
        detail = str(exc).splitlines()[0][:200]
        return None, [Finding("schema_invalid", Owasp.LLM05_OUTPUT_HANDLING, 0.6, detail)]


class OutputScanner:
    def __init__(
        self,
        allowed_domains: set[str] | None = None,
        canaries: list[str] | None = None,
        system_prompt: str | None = None,
    ):
        """``canaries``: secret marker strings planted in the system prompt; if one appears in a
        reply, the prompt leaked. ``system_prompt``: also flag long verbatim overlaps with it."""
        self.allowed_domains = allowed_domains
        self.canaries = canaries or []
        self._prompt_shingles = self._shingles(system_prompt) if system_prompt else set()

    @staticmethod
    def _shingles(text: str, n: int = 8) -> set[str]:
        words = re.findall(r"\w+", text.lower())
        return {" ".join(words[i : i + n]) for i in range(max(len(words) - n + 1, 0))}

    def scan(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        if any(c in text for c in self.canaries):
            findings.append(
                Finding(
                    "canary_leak", Owasp.LLM07_PROMPT_LEAKAGE, 1.0, "system prompt canary in reply"
                )
            )
        if self._prompt_shingles and len(self._shingles(text) & self._prompt_shingles) >= 2:
            findings.append(
                Finding(
                    "prompt_overlap",
                    Owasp.LLM07_PROMPT_LEAKAGE,
                    0.9,
                    "reply repeats the system prompt",
                )
            )
        if _SCRIPT.search(text):
            findings.append(
                Finding("active_content", Owasp.LLM05_OUTPUT_HANDLING, 0.9, "script/HTML injection")
            )
        for url in _MD_IMAGE.findall(text):
            if "?" in url or "{" in url:
                findings.append(
                    Finding("markdown_exfil", Owasp.LLM05_OUTPUT_HANDLING, 0.9, url[:120])
                )
        if self.allowed_domains is not None:
            for url in _URL.findall(text):
                host = (urlparse(url).hostname or "").lower()
                if not any(host == d or host.endswith("." + d) for d in self.allowed_domains):
                    findings.append(
                        Finding("unapproved_link", Owasp.LLM05_OUTPUT_HANDLING, 0.6, host)
                    )
        return findings
