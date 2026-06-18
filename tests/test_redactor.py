from __future__ import annotations

from chainlog_redactor_agent.config import parse_config
from chainlog_redactor_agent.redactor import Redactor


def test_default_redaction_rules_cover_common_secret_shapes(tmp_path):
    raw = {
        "agent": {"name": "redact-test", "checkpoint_path": str(tmp_path / "checkpoints.json")},
        "sources": [{"id": "app", "type": "file", "path": str(tmp_path / "app.log")}],
        "matchers": [{"name": "all", "pattern": ".*", "summary": "All"}],
        "outputs": {"jsonl": {"enabled": True, "path": str(tmp_path / "events.jsonl")}},
    }
    config = parse_config(raw, base_dir=tmp_path)
    redactor = Redactor(config.redaction_rules)

    result = redactor.redact(
        "ERROR jane@example.com from 203.0.113.44 Authorization: Bearer abcdefghijklmnop "
        "password=hunter2 token=secret ghp_abcdefghijklmnopqrstuvwxyz"
    )

    assert "jane@example.com" not in result.text
    assert "203.0.113.44" not in result.text
    assert "abcdefghijklmnop" not in result.text
    assert "hunter2" not in result.text
    assert "ghp_abcdefghijklmnopqrstuvwxyz" not in result.text
    assert result.counts["email"] == 1
    assert result.total >= 5
