from __future__ import annotations

import argparse
import json
import signal
from threading import Event
from typing import Sequence

from .config import ConfigError, load_config, summarize_config
from .service import RedactorAgent


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="chainlog-redactor-agent",
        description="Tail configured logs, redact sensitive values, and publish public-safe events.",
    )
    parser.add_argument("-c", "--config", required=True, help="Path to a JSON config file.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("test-config", help="Validate config and print a safe summary.")
    subparsers.add_parser("once", help="Poll configured sources once, publish events, and exit.")
    subparsers.add_parser("loop", help="Run continuously until interrupted.")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        parser.exit(2, f"configuration error: {exc}\n")

    if args.command == "test-config":
        print(json.dumps({"ok": True, **summarize_config(config)}, indent=2, sort_keys=True))
        return 0

    agent = RedactorAgent(config)
    if args.command == "once":
        result = agent.run_once()
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return 1 if result.errors else 0

    if args.command == "loop":
        stop = Event()

        def _stop(_signum: int, _frame: object) -> None:
            stop.set()

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)
        print(json.dumps({"ok": True, "status": "running", **summarize_config(config)}, indent=2, sort_keys=True))
        agent.run_forever(stop)
        print(json.dumps({"ok": True, "status": "stopped"}, indent=2, sort_keys=True))
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2
