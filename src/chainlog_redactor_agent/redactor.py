from __future__ import annotations

import re
from dataclasses import dataclass

from .config import RedactionRuleConfig


@dataclass(frozen=True)
class RedactionResult:
    text: str
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


class Redactor:
    def __init__(self, rules: tuple[RedactionRuleConfig, ...]):
        self._rules: list[tuple[RedactionRuleConfig, re.Pattern[str]]] = [(rule, rule.compile()) for rule in rules]

    def redact(self, text: str) -> RedactionResult:
        redacted = text
        counts: dict[str, int] = {}
        for rule, pattern in self._rules:
            redacted, count = pattern.subn(rule.placeholder, redacted)
            if count:
                counts[rule.name] = count
        return RedactionResult(text=redacted, counts=counts)
