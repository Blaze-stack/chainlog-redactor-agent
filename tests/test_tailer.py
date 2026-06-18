from __future__ import annotations

from datetime import datetime, timezone

from chainlog_redactor_agent.checkpoints import CheckpointStore
from chainlog_redactor_agent.config import parse_config
from chainlog_redactor_agent.tailer import LogTailer


def _config(tmp_path, log_path):
    return parse_config(
        {
            "agent": {
                "name": "tail-test",
                "checkpoint_path": str(tmp_path / "checkpoints.json"),
                "max_lines_per_source": 10,
            },
            "sources": [
                {
                    "id": "app",
                    "public_name": "application",
                    "type": "file",
                    "path": str(log_path),
                    "start_at": "beginning",
                }
            ],
            "matchers": [{"name": "errors", "pattern": "error", "summary": "Error"}],
            "outputs": {"jsonl": {"enabled": True, "path": str(tmp_path / "events.jsonl")}},
        },
        base_dir=tmp_path,
    )


def test_tailer_uses_checkpoints_and_skips_partial_lines(tmp_path):
    log_path = tmp_path / "app.log"
    log_path.write_text("one\npartial", encoding="utf-8")
    config = _config(tmp_path, log_path)
    checkpoints = CheckpointStore(config.agent.checkpoint_path)
    tailer = LogTailer(config, checkpoints)
    observed = datetime(2026, 6, 18, 12, 0, tzinfo=timezone.utc)

    first = tailer.poll(observed_at=observed)
    checkpoints.save()

    assert [line.text for line in first] == ["one"]

    with log_path.open("a", encoding="utf-8") as fh:
        fh.write("\nsecond\nthird")

    checkpoints = CheckpointStore(config.agent.checkpoint_path)
    tailer = LogTailer(config, checkpoints)
    second = tailer.poll(observed_at=observed)
    checkpoints.save()

    assert [line.text for line in second] == ["partial", "second"]

    with log_path.open("a", encoding="utf-8") as fh:
        fh.write("\n")

    checkpoints = CheckpointStore(config.agent.checkpoint_path)
    tailer = LogTailer(config, checkpoints)
    third = tailer.poll(observed_at=observed)

    assert [line.text for line in third] == ["third"]
