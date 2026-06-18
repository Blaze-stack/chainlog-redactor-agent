from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .checkpoints import CheckpointStore
from .config import AppConfig, SourceConfig


@dataclass(frozen=True)
class LogLine:
    source_id: str
    source_public_name: str
    file_path: Path
    text: str
    offset: int
    end_offset: int
    observed_at: datetime


class LogTailer:
    """Discovers configured sources and reads only complete new lines."""

    def __init__(self, config: AppConfig, checkpoints: CheckpointStore):
        self.config = config
        self.checkpoints = checkpoints

    def poll(self, observed_at: datetime | None = None) -> list[LogLine]:
        observed = observed_at or datetime.now(timezone.utc)
        all_lines: list[LogLine] = []
        for source in self.config.sources:
            remaining = self.config.agent.max_lines_per_source
            for file_path in discover_source_files(source):
                if remaining <= 0:
                    break
                lines = self._read_file(source, file_path, remaining, observed)
                all_lines.extend(lines)
                remaining -= len(lines)
        return all_lines

    def _read_file(self, source: SourceConfig, file_path: Path, limit: int, observed_at: datetime) -> list[LogLine]:
        try:
            stat_result = file_path.stat()
        except FileNotFoundError:
            return []
        if not file_path.is_file():
            return []

        checkpoint = self.checkpoints.get(source.id, file_path)
        if checkpoint is None:
            start_offset = 0 if source.start_at == "beginning" else stat_result.st_size
            self.checkpoints.update(source.id, file_path, start_offset, stat_result)
            if source.start_at == "end":
                return []
        elif stat_result.st_size < checkpoint.offset:
            start_offset = 0
        else:
            start_offset = checkpoint.offset

        lines: list[LogLine] = []
        current_offset = start_offset
        with file_path.open("rb") as fh:
            fh.seek(start_offset)
            while len(lines) < limit:
                line_offset = fh.tell()
                raw = fh.readline()
                if not raw:
                    break
                if not raw.endswith(b"\n") and fh.tell() >= stat_result.st_size:
                    fh.seek(line_offset)
                    break
                current_offset = fh.tell()
                text = raw.decode(source.encoding, errors="replace").rstrip("\r\n")
                lines.append(
                    LogLine(
                        source_id=source.id,
                        source_public_name=source.public_name,
                        file_path=file_path,
                        text=text,
                        offset=line_offset,
                        end_offset=current_offset,
                        observed_at=observed_at,
                    )
                )
            current_offset = fh.tell()

        latest_stat = file_path.stat()
        self.checkpoints.update(source.id, file_path, current_offset, latest_stat)
        return lines


def discover_source_files(source: SourceConfig) -> list[Path]:
    if source.type == "file":
        return [source.path]
    if not source.path.exists() or not source.path.is_dir():
        return []
    iterator = source.path.rglob(source.glob) if source.recursive else source.path.glob(source.glob)
    return sorted((path for path in iterator if path.is_file()), key=lambda item: str(item).lower())
