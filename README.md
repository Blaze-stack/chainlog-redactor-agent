# chainlog-redactor-agent

`chainlog-redactor-agent` is a deployable Python log tailer that turns private local logs into public-safe status and audit events. It watches only the files or directories named in its JSON config, stores byte-offset checkpoints, redacts sensitive values, groups matching lines into concise events, then publishes those events to Chainlog, Discord, JSONL, or any combination of the three.

The agent is designed for public status feeds where the signal matters but raw logs must never leave the machine.

## Features

- Explicit file and directory sources only. There are no default watched paths.
- Byte-offset checkpoints for restart-safe tailing.
- Complete-line reads so partially written log lines are held until finished.
- Configurable regex redaction for emails, IP addresses, bearer tokens, secret assignments, JWTs, GitHub-style tokens, and custom patterns.
- Match rules that group related lines into public-safe Chainlog events.
- Chainlog webhook output, Discord webhook output, and local JSONL output.
- Standard-library runtime with no required third-party dependencies.
- Testable output payload construction without live network calls.

## Install

```powershell
cd "C:\path\to\chainlog-redactor-agent"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

For production, install without the development test extra:

```powershell
python -m pip install .
```

## Configuration

Start from the example:

```powershell
Copy-Item config.example.json config.json
notepad config.json
chainlog-redactor-agent --config config.json test-config
```

The config has five main sections:

- `agent`: name, polling interval, checkpoint path, event window, and sample limits.
- `sources`: the exact local log files or directories to watch.
- `redaction.rules`: ordered regex replacements applied before any event leaves the process.
- `matchers`: regex rules that decide which redacted log lines become public events.
- `outputs`: Chainlog, Discord, and/or JSONL destinations.

Directory sources require an explicit `path` and can use `glob` plus `recursive`:

```json
{
  "id": "worker-logs",
  "public_name": "background workers",
  "type": "directory",
  "path": "C:\\services\\worker\\logs",
  "glob": "*.log",
  "recursive": false,
  "start_at": "end"
}
```

`start_at` controls first-run behavior:

- `end`: checkpoint the current end of the file and publish only future lines.
- `beginning`: publish existing complete lines on the first run.

## Usage

Validate a config:

```powershell
chainlog-redactor-agent --config config.json test-config
```

Run one polling pass:

```powershell
chainlog-redactor-agent --config config.json once
```

Run continuously:

```powershell
chainlog-redactor-agent --config config.json loop
```

The `test-config` output is intentionally safe: it lists source ids, public names, output names, matchers, redaction rule names, and checkpoint path. It does not print API keys or webhook tokens.

## Chainlog Payload

Each Chainlog event is posted as JSON:

```json
{
  "source": "chainlog-redactor-agent",
  "dedupe_key": "cle_...",
  "event_type": "log.redacted.error",
  "severity": "warning",
  "summary": "Redacted application error observed",
  "occurred_at": "2026-06-18T12:00:00Z",
  "tags": ["logs", "public-status"],
  "metadata": {
    "schema": "chainlog.redacted_log_event.v1",
    "agent": "prod-api-redactor",
    "source": {
      "id": "api-error-log",
      "public_name": "api errors"
    },
    "matcher": "errors",
    "count": 2,
    "samples": ["ERROR login failed for [REDACTED_EMAIL] token=[REDACTED_SECRET]"],
    "redactions": {
      "email": 1,
      "secret_assignment": 1
    }
  }
}
```

Only public source names and redacted samples are included. Full local file paths are not included in event payloads.

## Privacy And Safety Model

This agent is intentionally narrow.

- It does not watch arbitrary default paths.
- It does not capture keystrokes.
- It does not inspect browsers, cookies, credential stores, password managers, or token caches.
- It does not execute shell commands.
- It does not harvest environment variables.
- It tails only the configured local files and configured local directories.
- It refuses common browser and cookie store source paths during config validation.
- It sends redacted samples, counts, matcher names, severity, tags, and public source names only.

Redaction is regex-based. Keep the default rules enabled unless you have a stronger replacement set, and add project-specific patterns for service names, tenant ids, internal hostnames, request ids, or other values that should not be public.

For high-sensitivity logs, prefer JSONL output first, inspect the resulting events, then enable Chainlog or Discord.

## Deployment Notes

Run the agent under the least-privileged account that can read the chosen logs and write the checkpoint file. Protect the config file because webhook URLs and API keys are secrets.

Windows Task Scheduler example:

```powershell
$python = "C:\path\to\venv\Scripts\python.exe"
$project = "C:\path\to\chainlog-redactor-agent"
$config = "C:\path\to\chainlog-redactor-agent\config.json"
$action = New-ScheduledTaskAction -Execute $python -Argument "-m chainlog_redactor_agent --config `"$config`" loop" -WorkingDirectory $project
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "chainlog-redactor-agent" -Action $action -Trigger $trigger -Description "Publish redacted public-safe log events"
```

systemd example:

```ini
[Unit]
Description=Chainlog Redactor Agent
After=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/chainlog-redactor-agent
ExecStart=/opt/chainlog-redactor-agent/.venv/bin/python -m chainlog_redactor_agent --config /etc/chainlog-redactor-agent/config.json loop
Restart=always
RestartSec=5
User=chainlog-redactor

[Install]
WantedBy=multi-user.target
```

## Development

```powershell
python -m pip install -e ".[dev]"
python -m pytest
```

Tests cover config validation, redaction, checkpoint tailing, event grouping, and output payload construction. They do not perform live network calls.
