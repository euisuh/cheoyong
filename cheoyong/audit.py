import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .types import normalize_arg_key


class AuditLog:
    """Append decision records as JSON Lines or retain them in memory."""

    def __init__(
        self,
        path: str | Path | None = None,
        redact: Iterable[str] = (),
    ) -> None:
        self.records: list[dict[str, Any]] = []
        self._redact = {normalize_arg_key(key) for key in redact}
        self._path = Path(path).absolute() if path is not None else None
        if self._path is not None:
            os.close(self._open(self._path))

    @staticmethod
    def _open(path: Path) -> int:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        return os.open(path, flags, 0o600)

    def _redacted(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: (
                    "<redacted>"
                    if isinstance(key, str)
                    and normalize_arg_key(key) in self._redact
                    else self._redacted(item)
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._redacted(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._redacted(item) for item in value)
        if value is None or type(value) in (str, int, float, bool):
            return value
        return object.__repr__(value)

    def write(self, record: dict[str, Any]) -> None:
        prepared = dict(record)
        prepared["args"] = self._redacted(prepared["args"])
        line = json.dumps(prepared, default=repr)
        if self._path is None:
            self.records.append(json.loads(line))
            return
        data = (line + "\n").encode("utf-8")
        fd = self._open(self._path)
        try:
            if os.write(fd, data) != len(data):
                raise OSError("incomplete audit append")
        finally:
            os.close(fd)
