from __future__ import annotations

import pytest

from chainlog_redactor_agent.config import ConfigError, parse_config


def _base_config(tmp_path):
    return {
        "agent": {
            "name": "test-agent",
            "checkpoint_path": str(tmp_path / "checkpoints.json"),
            "poll_interval_seconds": 1,
            "max_lines_per_source": 100,
            "event_window_seconds": 30,
            "max_samples_per_event": 2,
        },
        "sources": [
            {
                "id": "app",
                "public_name": "application",
                "type": "file",
                "path": str(tmp_path / "app.log"),
                "start_at": "beginning",
            }
        ],
        "redaction": {
            "rules": [
                {
                    "name": "email",
                    "pattern": r"\b\S+@\S+\b",
                    "placeholder": "[EMAIL]",
                }
            ]
        },
        "matchers": [
            {
                "name": "errors",
                "pattern": "error",
                "flags": ["IGNORECASE"],
                "severity": "warning",
                "event_type": "log.redacted.error",
                "summary": "Error observed",
                "tags": ["test"],
            }
        ],
        "outputs": {
            "jsonl": {
                "enabled": True,
                "path": str(tmp_path / "events.jsonl"),
            }
        },
    }


def test_parse_valid_config_resolves_paths(tmp_path):
    config = parse_config(_base_config(tmp_path), base_dir=tmp_path)

    assert config.agent.name == "test-agent"
    assert config.sources[0].id == "app"
    assert config.sources[0].path.is_absolute()
    assert config.outputs.enabled_names() == ["jsonl"]
    assert config.matchers[0].flags != 0


def test_rejects_missing_sources(tmp_path):
    raw = _base_config(tmp_path)
    raw["sources"] = []

    with pytest.raises(ConfigError, match="sources must include"):
        parse_config(raw, base_dir=tmp_path)


def test_rejects_browser_cookie_store_paths(tmp_path):
    raw = _base_config(tmp_path)
    raw["sources"][0]["path"] = str(tmp_path / "Chrome" / "User Data" / "Default" / "Cookies")

    with pytest.raises(ConfigError, match="browser, cookie, or credential"):
        parse_config(raw, base_dir=tmp_path)


def test_rejects_output_without_destination(tmp_path):
    raw = _base_config(tmp_path)
    raw["outputs"] = {"chainlog": {"enabled": True}}

    with pytest.raises(ConfigError, match="endpoint_url"):
        parse_config(raw, base_dir=tmp_path)
