from __future__ import annotations

import time
from dataclasses import dataclass, field
from threading import Event

from .checkpoints import CheckpointStore
from .config import AppConfig
from .events import ChainlogEvent, EventBuilder
from .outputs import OutputDelivery, OutputError, OutputSink, build_outputs
from .redactor import Redactor
from .tailer import LogTailer


@dataclass(frozen=True)
class AgentRunResult:
    lines_read: int
    events_built: int
    deliveries: tuple[OutputDelivery, ...] = field(default_factory=tuple)
    errors: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "lines_read": self.lines_read,
            "events_built": self.events_built,
            "deliveries": [delivery.__dict__ for delivery in self.deliveries],
            "errors": list(self.errors),
        }


class RedactorAgent:
    def __init__(self, config: AppConfig, outputs: list[OutputSink] | None = None):
        self.config = config
        self.checkpoints = CheckpointStore(config.agent.checkpoint_path)
        self.tailer = LogTailer(config, self.checkpoints)
        self.redactor = Redactor(config.redaction_rules)
        self.event_builder = EventBuilder(config, self.redactor)
        self.outputs = outputs if outputs is not None else build_outputs(config)

    def run_once(self) -> AgentRunResult:
        lines = self.tailer.poll()
        events = self.event_builder.build(lines)
        deliveries: list[OutputDelivery] = []
        errors: list[str] = []
        for event in events:
            for output in self.outputs:
                try:
                    deliveries.append(output.send(event))
                except OutputError as exc:
                    errors.append(f"{output.name}:{event.event_id}:{exc}")
        self.checkpoints.save()
        return AgentRunResult(
            lines_read=len(lines),
            events_built=len(events),
            deliveries=tuple(deliveries),
            errors=tuple(errors),
        )

    def run_forever(self, stop_event: Event | None = None) -> None:
        stop = stop_event or Event()
        while not stop.is_set():
            self.run_once()
            stop.wait(self.config.agent.poll_interval_seconds)


class MemoryOutput:
    """Small test/support sink that stores events without network IO."""

    name = "memory"

    def __init__(self):
        self.events: list[ChainlogEvent] = []

    def send(self, event: ChainlogEvent) -> OutputDelivery:
        self.events.append(event)
        return OutputDelivery(output=self.name, event_id=event.event_id, status="stored")
