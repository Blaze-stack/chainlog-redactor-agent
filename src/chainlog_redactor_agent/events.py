from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any

from .config import AppConfig, MatcherConfig
from .redactor import Redactor
from .tailer import LogLine


@dataclass(frozen=True)
class ChainlogEvent:
    event_id: str
    schema: str
    agent: str
    source_id: str
    source_public_name: str
    matcher: str
    severity: str
    event_type: str
    summary: str
    tags: tuple[str, ...]
    count: int
    first_seen: datetime
    last_seen: datetime
    samples: tuple[str, ...]
    redactions: dict[str, int]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "event_id": self.event_id,
            "agent": self.agent,
            "source": {
                "id": self.source_id,
                "public_name": self.source_public_name,
            },
            "matcher": self.matcher,
            "severity": self.severity,
            "event_type": self.event_type,
            "summary": self.summary,
            "tags": list(self.tags),
            "count": self.count,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "samples": list(self.samples),
            "redactions": dict(sorted(self.redactions.items())),
        }


@dataclass
class _Group:
    matcher: MatcherConfig
    source_id: str
    source_public_name: str
    bucket: int
    first_seen: datetime
    last_seen: datetime
    count: int = 0
    samples: list[str] = field(default_factory=list)
    redactions: dict[str, int] = field(default_factory=dict)


class EventBuilder:
    def __init__(self, config: AppConfig, redactor: Redactor):
        self.config = config
        self.redactor = redactor
        self._compiled = [(matcher, matcher.compile()) for matcher in config.matchers]

    def build(self, lines: list[LogLine]) -> list[ChainlogEvent]:
        groups: dict[tuple[str, str, int], _Group] = {}
        for line in lines:
            for matcher, pattern in self._compiled:
                if not pattern.search(line.text):
                    continue
                window = matcher.window_seconds
                if window is None:
                    window = self.config.agent.event_window_seconds
                bucket = _bucket(line.observed_at, window)
                key = (line.source_id, matcher.name, bucket)
                group = groups.get(key)
                if group is None:
                    group = _Group(
                        matcher=matcher,
                        source_id=line.source_id,
                        source_public_name=line.source_public_name,
                        bucket=bucket,
                        first_seen=line.observed_at,
                        last_seen=line.observed_at,
                    )
                    groups[key] = group
                group.count += 1
                group.last_seen = max(group.last_seen, line.observed_at)
                group.first_seen = min(group.first_seen, line.observed_at)
                redacted = self.redactor.redact(line.text)
                if len(group.samples) < self.config.agent.max_samples_per_event:
                    group.samples.append(redacted.text)
                for name, count in redacted.counts.items():
                    group.redactions[name] = group.redactions.get(name, 0) + count

        events = [self._event_from_group(group) for group in groups.values()]
        return sorted(events, key=lambda event: (event.first_seen, event.source_id, event.matcher))

    def _event_from_group(self, group: _Group) -> ChainlogEvent:
        matcher = group.matcher
        tags = tuple(sorted(set(matcher.tags)))
        first_sample = group.samples[0] if group.samples else ""
        event_id = _event_id(
            self.config.agent.name,
            group.source_id,
            matcher.name,
            group.bucket,
            first_sample,
        )
        return ChainlogEvent(
            event_id=event_id,
            schema="chainlog.redacted_log_event.v1",
            agent=self.config.agent.name,
            source_id=group.source_id,
            source_public_name=group.source_public_name,
            matcher=matcher.name,
            severity=matcher.severity,
            event_type=matcher.event_type,
            summary=matcher.summary,
            tags=tags,
            count=group.count,
            first_seen=group.first_seen,
            last_seen=group.last_seen,
            samples=tuple(group.samples),
            redactions=group.redactions,
        )


def _bucket(value: datetime, window_seconds: int) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    if window_seconds <= 0:
        return int(value.timestamp() * 1000)
    return int(value.timestamp()) // window_seconds


def _event_id(agent: str, source_id: str, matcher: str, bucket: int, first_sample: str) -> str:
    material = f"{agent}\0{source_id}\0{matcher}\0{bucket}\0{first_sample}".encode("utf-8", errors="replace")
    return "cle_" + sha256(material).hexdigest()[:24]


def _iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
