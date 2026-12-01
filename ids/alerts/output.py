"""Concise console and JSONL output for successful Alert processing results."""

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import TextIO

from ids.alerts.models import (
    Alert,
    AlertProcessingResult,
    AlertProcessingStatus,
    AlertSeverity,
    JsonModel,
)


class AlertOutputError(RuntimeError):
    """An alert output destination could not be opened or written."""


class AlertOutputAction(StrEnum):
    CREATED = "created"
    UPDATED = "updated"


@dataclass(frozen=True, slots=True)
class AlertOutputRecord(JsonModel):
    """Short change-log record; the repository remains the current state."""

    action: AlertOutputAction
    alert_id: str
    first_seen: datetime
    last_seen: datetime
    count: int
    severity: AlertSeverity
    sid: int
    msg: str
    src_ip: str
    dst_ip: str
    protocol: str
    application_protocol: str
    schema_version: str = field(default="1.0", init=False)


def _action(status: AlertProcessingStatus) -> AlertOutputAction | None:
    if status is AlertProcessingStatus.CREATED:
        return AlertOutputAction.CREATED
    if status is AlertProcessingStatus.AGGREGATED:
        return AlertOutputAction.UPDATED
    return None


def alert_output_record(result: AlertProcessingResult) -> AlertOutputRecord | None:
    """Convert successful processing to output; filtered/rejected emit nothing."""
    if not isinstance(result, AlertProcessingResult):
        raise TypeError("result must be an AlertProcessingResult instance")
    if not isinstance(result.status, AlertProcessingStatus):
        raise ValueError("result status must be an AlertProcessingStatus value")
    action = _action(result.status)
    if action is None:
        if result.alert is not None:
            raise ValueError("filtered/rejected result must not contain an Alert")
        return None
    if not isinstance(result.alert, Alert):
        raise ValueError("created/aggregated result must contain an Alert")

    alert = result.alert
    return AlertOutputRecord(
        action=action,
        alert_id=alert.alert_id,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        count=alert.count,
        severity=alert.severity,
        sid=alert.sid,
        msg=alert.msg,
        src_ip=alert.src_ip,
        dst_ip=alert.dst_ip,
        protocol=alert.protocol,
        application_protocol=alert.application_protocol,
    )


def format_console_alert(record: AlertOutputRecord) -> str:
    """Render one compact, human-readable line without a trailing newline."""
    if not isinstance(record, AlertOutputRecord):
        raise TypeError("record must be an AlertOutputRecord instance")
    message = json.dumps(record.msg, ensure_ascii=False)[1:-1]
    return (
        f"[{record.action.value.upper()}] {record.severity.value} "
        f"SID={record.sid} {record.src_ip} -> {record.dst_ip} "
        f"{record.protocol}/{record.application_protocol} count={record.count} "
        f"alert_id={record.alert_id} msg={message}"
    )


class AlertOutputWriter:
    """Write successful Alert results to an optional JSONL file and/or console."""

    def __init__(
        self,
        file_path: str | Path | None = None,
        console: TextIO | None = None,
        *,
        append: bool = False,
    ) -> None:
        if file_path is None and console is None:
            raise ValueError("at least one alert output destination is required")
        if file_path is not None and (
            not isinstance(file_path, (str, Path)) or not str(file_path).strip()
        ):
            raise ValueError("alert output file path must be non-empty text")
        if type(append) is not bool:
            raise TypeError("append must be a bool")
        if console is not None and (
            not callable(getattr(console, "write", None))
            or not callable(getattr(console, "flush", None))
        ):
            raise TypeError("console must provide write() and flush()")
        self.file_path = None if file_path is None else Path(file_path)
        self.console = console
        self.append = append
        self._file: TextIO | None = None
        self._active = False

    def __enter__(self) -> "AlertOutputWriter":
        if self._active:
            raise AlertOutputError("Alert output writer is already open")
        try:
            if self.file_path is not None:
                self.file_path.parent.mkdir(parents=True, exist_ok=True)
                self._file = self.file_path.open(
                    "a" if self.append else "w",
                    encoding="utf-8",
                    buffering=1,
                )
            self._active = True
            return self
        except (OSError, UnicodeError) as error:
            self._file = None
            raise AlertOutputError(f"Cannot open alert output: {error}") from error

    def write(self, result: AlertProcessingResult) -> bool:
        """Write one successful result; return False when no alert is emitted."""
        if not self._active:
            raise AlertOutputError(
                "Alert output writer must be used inside a with block"
            )
        record = alert_output_record(result)
        if record is None:
            return False

        if self._file is not None:
            try:
                line = json.dumps(
                    record.to_dict(),
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                )
                self._file.write(line + "\n")
                self._file.flush()
            except (OSError, UnicodeError, ValueError) as error:
                raise AlertOutputError(
                    f"Cannot write alert JSONL output: {error}"
                ) from error

        if self.console is not None:
            try:
                self.console.write(format_console_alert(record) + "\n")
                self.console.flush()
            except (OSError, UnicodeError) as error:
                raise AlertOutputError(
                    f"Cannot write alert console output: {error}"
                ) from error
        return True

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            if self._file is not None:
                self._file.close()
        except OSError as error:
            if exc_value is None:
                raise AlertOutputError(f"Cannot close alert output: {error}") from error
        finally:
            self._file = None
            self._active = False
