from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any


class CheckpointError(RuntimeError):
    """Raised when checkpoints cannot be read or written."""


@dataclass
class FileCheckpoint:
    offset: int = 0
    size: int = 0
    mtime_ns: int = 0


class CheckpointStore:
    """JSON-backed byte-offset checkpoints keyed by source id and file path."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._files: dict[str, dict[str, Any]] = {}
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            self._files = {}
            return
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise CheckpointError(f"cannot read checkpoint file {self.path}: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("version") != 1:
            raise CheckpointError(f"unsupported checkpoint file format: {self.path}")
        files = payload.get("files", {})
        if not isinstance(files, dict):
            raise CheckpointError(f"checkpoint file has invalid files object: {self.path}")
        self._files = files

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "files": self._files}
        temp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        try:
            with temp_path.open("w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.replace(temp_path, self.path)
        except OSError as exc:
            raise CheckpointError(f"cannot write checkpoint file {self.path}: {exc}") from exc

    def get(self, source_id: str, file_path: str | Path) -> FileCheckpoint | None:
        record = self._files.get(self._key(source_id, file_path))
        if not isinstance(record, dict):
            return None
        try:
            return FileCheckpoint(
                offset=int(record.get("offset", 0)),
                size=int(record.get("size", 0)),
                mtime_ns=int(record.get("mtime_ns", 0)),
            )
        except (TypeError, ValueError):
            return None

    def update(self, source_id: str, file_path: str | Path, offset: int, stat_result: os.stat_result) -> None:
        key = self._key(source_id, file_path)
        self._files[key] = {
            "source_id": source_id,
            "path": str(Path(file_path)),
            **asdict(FileCheckpoint(offset=max(0, offset), size=stat_result.st_size, mtime_ns=stat_result.st_mtime_ns)),
        }

    @staticmethod
    def _key(source_id: str, file_path: str | Path) -> str:
        material = f"{source_id}\0{Path(file_path)}".encode("utf-8", errors="replace")
        return sha256(material).hexdigest()
