from dataclasses import dataclass, field
from enum import Enum


class Action(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"  # allowed after sensitive spans were masked
    BLOCK = "block"


class Owasp(str, Enum):
    """OWASP Top 10 for LLM Applications (2025) categories these guards address."""

    LLM01_PROMPT_INJECTION = "LLM01:2025 Prompt Injection"
    LLM02_SENSITIVE_INFO = "LLM02:2025 Sensitive Information Disclosure"
    LLM05_OUTPUT_HANDLING = "LLM05:2025 Improper Output Handling"
    LLM06_EXCESSIVE_AGENCY = "LLM06:2025 Excessive Agency"
    LLM07_PROMPT_LEAKAGE = "LLM07:2025 System Prompt Leakage"
    LLM10_UNBOUNDED_CONSUMPTION = "LLM10:2025 Unbounded Consumption"


@dataclass
class Finding:
    rule: str
    category: Owasp
    severity: float  # 0..1
    detail: str = ""


@dataclass
class GuardResult:
    action: Action
    text: str
    findings: list[Finding] = field(default_factory=list)
    redactions: dict[str, str] = field(default_factory=dict)  # placeholder -> original

    @property
    def allowed(self) -> bool:
        return self.action != Action.BLOCK

    def to_dict(self) -> dict:
        return {
            "action": self.action.value,
            "allowed": self.allowed,
            "text": self.text,
            "findings": [
                {
                    "rule": f.rule,
                    "category": f.category.value,
                    "severity": f.severity,
                    "detail": f.detail,
                }
                for f in self.findings
            ],
        }
