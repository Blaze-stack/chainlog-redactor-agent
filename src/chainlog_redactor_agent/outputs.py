from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib import request

from .config import AppConfig, ChainlogOutputConfig, DiscordOutputConfig, JsonlOutputConfig
from .events import ChainlogEvent


class OutputError(RuntimeError):
    """Raised when an output sink cannot publish an event."""


@dataclass(frozen=True)
class OutputDelivery:
    output: str
    event_id: str
    status: str


class OutputSink(Protocol):
    name: str

    def send(self, event: ChainlogEvent) -> OutputDelivery:
        ...


class ChainlogOutput:
    name = "chainlog"

    def __init__(self, config: ChainlogOutputConfig):
        if not config.endpoint_url:
            raise OutputError("Chainlog endpoint_url is required")
        self.config = config

    def build_payload(self, event: ChainlogEvent) -> dict[str, object]:
        public = event.to_public_dict()
        return {
            "source": "chainlog-redactor-agent",
            "dedupe_key": event.event_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "summary": event.summary,
            "occurred_at": public["last_seen"],
            "tags": public["tags"],
            "metadata": {
                "schema": event.schema,
                "agent": event.agent,
                "source": public["source"],
                "matcher": event.matcher,
                "count": event.count,
                "samples": public["samples"],
                "redactions": public["redactions"],
            },
        }

    def send(self, event: ChainlogEvent) -> OutputDelivery:
        payload = json.dumps(self.build_payload(event), sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "chainlog-redactor-agent/0.1.0",
            **self.config.extra_headers,
        }
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        req = request.Request(self.config.endpoint_url, data=payload, headers=headers, method="POST")
        try:
            with request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                status = getattr(resp, "status", 200)
        except OSError as exc:
            raise OutputError(f"Chainlog publish failed: {exc}") from exc
        return OutputDelivery(output=self.name, event_id=event.event_id, status=str(status))


class DiscordOutput:
    name = "discord"

    def __init__(self, config: DiscordOutputConfig):
        if not config.webhook_url:
            raise OutputError("Discord webhook_url is required")
        self.config = config

    def build_payload(self, event: ChainlogEvent) -> dict[str, object]:
        public = event.to_public_dict()
        sample_text = "\n".join(f"- {sample}" for sample in event.samples)
        if len(sample_text) > 1800:
            sample_text = sample_text[:1797] + "..."
        return {
            "username": self.config.username,
            "embeds": [
                {
                    "title": event.summary,
                    "description": sample_text or "Redacted log match observed.",
                    "color": _discord_color(event.severity),
                    "timestamp": public["last_seen"],
                    "fields": [
                        {"name": "Severity", "value": event.severity, "inline": True},
                        {"name": "Source", "value": event.source_public_name, "inline": True},
                        {"name": "Count", "value": str(event.count), "inline": True},
                        {"name": "Redactions", "value": _redaction_summary(event.redactions), "inline": False},
                        {"name": "Event ID", "value": event.event_id, "inline": False},
                    ],
                    "footer": {"text": "chainlog-redactor-agent"},
                }
            ],
        }

    def send(self, event: ChainlogEvent) -> OutputDelivery:
        payload = json.dumps(self.build_payload(event), sort_keys=True).encode("utf-8")
        req = request.Request(
            self.config.webhook_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "chainlog-redactor-agent/0.1.0"},
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                status = getattr(resp, "status", 204)
        except OSError as exc:
            raise OutputError(f"Discord publish failed: {exc}") from exc
        return OutputDelivery(output=self.name, event_id=event.event_id, status=str(status))


class JsonlOutput:
    name = "jsonl"

    def __init__(self, config: JsonlOutputConfig):
        if not config.path:
            raise OutputError("JSONL output path is required")
        self.path = Path(config.path)

    def build_payload(self, event: ChainlogEvent) -> dict[str, object]:
        return event.to_public_dict()

    def send(self, event: ChainlogEvent) -> OutputDelivery:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            json.dump(self.build_payload(event), fh, sort_keys=True)
            fh.write("\n")
        return OutputDelivery(output=self.name, event_id=event.event_id, status="written")


def build_outputs(config: AppConfig) -> list[OutputSink]:
    outputs: list[OutputSink] = []
    if config.outputs.chainlog.enabled:
        outputs.append(ChainlogOutput(config.outputs.chainlog))
    if config.outputs.discord.enabled:
        outputs.append(DiscordOutput(config.outputs.discord))
    if config.outputs.jsonl.enabled:
        outputs.append(JsonlOutput(config.outputs.jsonl))
    return outputs


def _redaction_summary(redactions: dict[str, int]) -> str:
    if not redactions:
        return "none"
    return ", ".join(f"{name}: {count}" for name, count in sorted(redactions.items()))


def _discord_color(severity: str) -> int:
    return {
        "debug": 0x95A5A6,
        "info": 0x3498DB,
        "notice": 0x2ECC71,
        "warning": 0xF1C40F,
        "error": 0xE67E22,
        "critical": 0xE74C3C,
    }.get(severity, 0x3498DB)
