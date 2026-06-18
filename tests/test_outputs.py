from __future__ import annotations

import json
from datetime import datetime, timezone

from chainlog_redactor_agent.config import ChainlogOutputConfig, DiscordOutputConfig, JsonlOutputConfig
from chainlog_redactor_agent.events import ChainlogEvent
from chainlog_redactor_agent.outputs import ChainlogOutput, DiscordOutput, JsonlOutput


def _event():
    now = datetime(2026, 6, 18, 12, 0, tzinfo=timezone.utc)
    return ChainlogEvent(
        event_id="cle_test",
        schema="chainlog.redacted_log_event.v1",
        agent="output-test",
        source_id="api",
        source_public_name="public api",
        matcher="errors",
        severity="warning",
        event_type="log.error",
        summary="Error observed",
        tags=("logs",),
        count=1,
        first_seen=now,
        last_seen=now,
        samples=("ERROR user=[EMAIL] token=[SECRET]",),
        redactions={"email": 1, "secret": 1},
    )


def test_chainlog_payload_is_public_safe():
    output = ChainlogOutput(ChainlogOutputConfig(enabled=True, endpoint_url="https://chainlog.example/events"))

    payload = output.build_payload(_event())

    assert payload["dedupe_key"] == "cle_test"
    assert payload["metadata"]["source"]["public_name"] == "public api"
    assert "token=[SECRET]" in str(payload)
    assert "jane@example.com" not in str(payload)


def test_discord_payload_contains_embed_without_network():
    output = DiscordOutput(DiscordOutputConfig(enabled=True, webhook_url="https://discord.example/webhook"))

    payload = output.build_payload(_event())

    assert payload["embeds"][0]["title"] == "Error observed"
    assert payload["embeds"][0]["fields"][1]["value"] == "public api"


def test_jsonl_output_writes_one_public_event(tmp_path):
    output_path = tmp_path / "events.jsonl"
    output = JsonlOutput(JsonlOutputConfig(enabled=True, path=output_path))

    delivery = output.send(_event())

    assert delivery.status == "written"
    rows = [json.loads(line) for line in output_path.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["event_id"] == "cle_test"
    assert rows[0]["samples"] == ["ERROR user=[EMAIL] token=[SECRET]"]
