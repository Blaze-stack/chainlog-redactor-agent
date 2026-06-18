from __future__ import annotations

from datetime import datetime, timezone

from chainlog_redactor_agent.config import parse_config
from chainlog_redactor_agent.events import EventBuilder
from chainlog_redactor_agent.redactor import Redactor
from chainlog_redactor_agent.tailer import LogLine


def test_event_builder_groups_and_redacts_samples(tmp_path):
    config = parse_config(
        {
            "agent": {
                "name": "event-test",
                "checkpoint_path": str(tmp_path / "checkpoints.json"),
                "event_window_seconds": 60,
                "max_samples_per_event": 1,
            },
            "sources": [{"id": "api", "public_name": "public api", "type": "file", "path": str(tmp_path / "api.log")}],
            "redaction": {
                "rules": [
                    {
                        "name": "email",
                        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                        "placeholder": "[EMAIL]",
                    },
                    {"name": "secret", "pattern": r"token=\S+", "placeholder": "token=[SECRET]"},
                ]
            },
            "matchers": [
                {
                    "name": "errors",
                    "pattern": "error",
                    "flags": ["IGNORECASE"],
                    "severity": "warning",
                    "event_type": "log.error",
                    "summary": "Error observed",
                    "tags": ["b", "a", "a"],
                }
            ],
            "outputs": {"jsonl": {"enabled": True, "path": str(tmp_path / "events.jsonl")}},
        },
        base_dir=tmp_path,
    )
    now = datetime(2026, 6, 18, 12, 0, tzinfo=timezone.utc)
    lines = [
        LogLine("api", "public api", tmp_path / "api.log", "ERROR user=jane@example.com token=abc", 0, 1, now),
        LogLine("api", "public api", tmp_path / "api.log", "error user=john@example.com token=def", 1, 2, now),
    ]

    events = EventBuilder(config, Redactor(config.redaction_rules)).build(lines)

    assert len(events) == 1
    event = events[0]
    assert event.count == 2
    assert event.samples == ("ERROR user=[EMAIL] token=[SECRET]",)
    assert event.redactions == {"email": 2, "secret": 2}
    assert event.tags == ("a", "b")
    public_payload = event.to_public_dict()
    assert "jane@example.com" not in str(public_payload)
    assert str(tmp_path) not in str(public_payload)
