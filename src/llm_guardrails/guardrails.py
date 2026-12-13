"""One object that runs every input check and every output check, and wraps an LLM call."""

import logging
from collections.abc import Callable

from pydantic import BaseModel

from .detectors import PIIRedactor, PromptInjectionDetector, TopicPolicy, ToxicityFilter
from .output import OutputScanner, validate_schema
from .types import Action, Finding, GuardResult, Owasp

log = logging.getLogger(__name__)
REFUSAL = "Sorry, I can't help with that request."


class Guardrails:
    def __init__(
        self,
        injection: PromptInjectionDetector | None = None,
        pii: PIIRedactor | None = None,
        topics: TopicPolicy | None = None,
        toxicity: ToxicityFilter | None = None,
        output: OutputScanner | None = None,
        max_input_chars: int = 8000,
        block_threshold: float = 0.6,
    ):
        self.injection = injection or PromptInjectionDetector(threshold=block_threshold)
        self.pii = pii or PIIRedactor(use_presidio=None)
        self.topics = topics or TopicPolicy()
        self.toxicity = toxicity or ToxicityFilter()
        self.output = output or OutputScanner()
        self.max_input_chars = max_input_chars
        self.block_threshold = block_threshold

    # ---- input --------------------------------------------------------------------------
    def check_input(self, text: str) -> GuardResult:
        if len(text) > self.max_input_chars:
            f = Finding(
                "input_too_long", Owasp.LLM10_UNBOUNDED_CONSUMPTION, 1.0, f"{len(text)} chars"
            )
            return GuardResult(Action.BLOCK, REFUSAL, [f])

        is_attack, findings = self.injection.is_attack(text)
        findings += self.topics.scan(text)
        if is_attack or any(f.rule.startswith("topic:") for f in findings):
            log.warning("input blocked", extra={"rules": [f.rule for f in findings]})
            return GuardResult(Action.BLOCK, REFUSAL, findings)

        redacted, mapping, pii_findings = self.pii.redact(text)
        findings += pii_findings
        action = Action.REDACT if mapping else Action.ALLOW
        return GuardResult(action, redacted, findings, mapping)

    # ---- output -------------------------------------------------------------------------
    def check_output(self, text: str, schema: type[BaseModel] | None = None) -> GuardResult:
        findings = self.output.scan(text) + self.toxicity.scan(text)
        if schema is not None:
            _, schema_findings = validate_schema(text, schema)
            findings += schema_findings
        if any(f.severity >= self.block_threshold for f in findings):
            log.warning("output blocked", extra={"rules": [f.rule for f in findings]})
            return GuardResult(Action.BLOCK, REFUSAL, findings)

        redacted, mapping, pii_findings = self.pii.redact(text)
        findings += pii_findings
        return GuardResult(Action.REDACT if mapping else Action.ALLOW, redacted, findings, mapping)

    # ---- wrapping a model call ----------------------------------------------------------
    def guarded_call(
        self,
        llm: Callable[[str], str],
        prompt: str,
        schema: type[BaseModel] | None = None,
        retries: int = 1,
    ) -> GuardResult:
        """Screen the prompt, call the model on the redacted text, screen the reply.

        If the reply fails schema validation, re-ask once with the validation error, which fixes
        most formatting slips without surfacing them to the user.
        """
        inbound = self.check_input(prompt)
        if not inbound.allowed:
            return inbound
        attempt_prompt = inbound.text
        result = None
        for _ in range(retries + 1):
            reply = llm(attempt_prompt)
            result = self.check_output(reply, schema)
            schema_errors = [f for f in result.findings if f.rule == "schema_invalid"]
            if result.allowed or not schema_errors or len(result.findings) > len(schema_errors):
                break
            attempt_prompt = (
                f"{inbound.text}\n\nYour previous reply was not valid JSON for the "
                f"required schema ({schema_errors[0].detail}). Reply with valid JSON only."
            )
        result.findings = inbound.findings + result.findings
        return result
