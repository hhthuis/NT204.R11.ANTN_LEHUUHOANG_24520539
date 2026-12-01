import io
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ids.alerts.models import (
    Alert,
    AlertProcessingResult,
    AlertProcessingStatus,
    AlertSeverity,
)
from ids.alerts.output import (
    AlertOutputAction,
    AlertOutputError,
    AlertOutputWriter,
    alert_output_record,
    format_console_alert,
)


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def alert(**changes) -> Alert:
    item = Alert(
        alert_id="alert-output-001",
        first_seen=BASE,
        last_seen=BASE,
        count=1,
        sid=100010,
        rev=1,
        msg="HTTP attack detected",
        severity=AlertSeverity.HIGH,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol="TCP",
        application_protocol="HTTP",
    )
    return replace(item, **changes)


def result(status=AlertProcessingStatus.CREATED, item=None):
    return AlertProcessingResult(
        status=status,
        alert=alert() if item is None else item,
    )


def test_created_result_becomes_concise_record_with_utc_timestamps():
    record = alert_output_record(result())

    assert record.action is AlertOutputAction.CREATED
    assert record.to_dict() == {
        "action": "created",
        "alert_id": "alert-output-001",
        "first_seen": "2026-12-01T03:00:00.000000Z",
        "last_seen": "2026-12-01T03:00:00.000000Z",
        "count": 1,
        "severity": "HIGH",
        "sid": 100010,
        "msg": "HTTP attack detected",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "protocol": "TCP",
        "application_protocol": "HTTP",
        "schema_version": "1.0",
    }


def test_aggregated_result_is_explicitly_an_update():
    updated = alert(last_seen=BASE + timedelta(seconds=20), count=2)
    record = alert_output_record(result(AlertProcessingStatus.AGGREGATED, updated))

    assert record.action is AlertOutputAction.UPDATED
    assert record.alert_id == "alert-output-001"
    assert record.count == 2
    assert record.last_seen == BASE + timedelta(seconds=20)


def test_console_line_distinguishes_created_and_updated():
    created = format_console_alert(alert_output_record(result()))
    updated = format_console_alert(
        alert_output_record(
            result(AlertProcessingStatus.AGGREGATED, alert(count=2))
        )
    )

    assert created.startswith("[CREATED] HIGH SID=100010")
    assert updated.startswith("[UPDATED] HIGH SID=100010")
    assert "192.0.2.10 -> 198.51.100.20" in updated
    assert "count=2" in updated
    assert "alert_id=alert-output-001" in updated


def test_console_message_control_characters_cannot_create_extra_log_lines():
    record = alert_output_record(result(item=alert(msg="line one\nline two\x1b")))

    rendered = format_console_alert(record)

    assert rendered.count("\n") == 0
    assert "line one\\nline two\\u001b" in rendered


def test_writer_outputs_jsonl_file_and_console_without_closing_console(tmp_path):
    path = tmp_path / "nested" / "alerts.jsonl"
    console = io.StringIO()
    updated = alert(last_seen=BASE + timedelta(seconds=20), count=2)

    with AlertOutputWriter(path, console) as writer:
        assert writer.write(result()) is True
        assert writer.write(result(AlertProcessingStatus.AGGREGATED, updated)) is True

    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert [row["action"] for row in rows] == ["created", "updated"]
    assert [row["count"] for row in rows] == [1, 2]
    assert console.closed is False
    assert [line.split("]", 1)[0] for line in console.getvalue().splitlines()] == [
        "[CREATED",
        "[UPDATED",
    ]


def test_append_keeps_existing_alert_change_log(tmp_path):
    path = tmp_path / "alerts.jsonl"
    with AlertOutputWriter(path) as writer:
        writer.write(result())
    with AlertOutputWriter(path, append=True) as writer:
        writer.write(result(AlertProcessingStatus.AGGREGATED, alert(count=2)))

    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert [row["action"] for row in rows] == ["created", "updated"]


@pytest.mark.parametrize(
    "status",
    [AlertProcessingStatus.FILTERED, AlertProcessingStatus.REJECTED],
)
def test_filtered_and_rejected_results_are_not_emitted(tmp_path, status):
    path = tmp_path / "alerts.jsonl"
    processing = AlertProcessingResult(status, code="reason", reason="not an alert")

    with AlertOutputWriter(path) as writer:
        assert writer.write(processing) is False

    assert path.read_text() == ""


def test_invalid_processing_result_contract_is_rejected():
    with pytest.raises(ValueError, match="must contain an Alert"):
        alert_output_record(AlertProcessingResult(AlertProcessingStatus.CREATED))
    with pytest.raises(ValueError, match="must not contain"):
        alert_output_record(
            AlertProcessingResult(AlertProcessingStatus.REJECTED, alert=alert())
        )
    with pytest.raises(TypeError, match="AlertProcessingResult"):
        alert_output_record(alert())
    with pytest.raises(ValueError, match="status"):
        alert_output_record(AlertProcessingResult("created", alert=alert()))


class BrokenConsole:
    def write(self, value):
        raise BrokenPipeError("consumer closed")

    def flush(self):
        pass


class BrokenFile:
    def write(self, value):
        raise OSError("disk unavailable")

    def flush(self):
        pass

    def close(self):
        pass


def test_console_write_failure_is_reported():
    with AlertOutputWriter(console=BrokenConsole()) as writer:
        with pytest.raises(AlertOutputError, match="console output"):
            writer.write(result())


def test_file_write_failure_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "open", lambda *args, **kwargs: BrokenFile())

    with AlertOutputWriter(tmp_path / "alerts.jsonl") as writer:
        with pytest.raises(AlertOutputError, match="JSONL output"):
            writer.write(result())


def test_open_failure_is_reported(tmp_path):
    directory = tmp_path / "is-a-directory"
    directory.mkdir()

    with pytest.raises(AlertOutputError, match="Cannot open"):
        with AlertOutputWriter(directory):
            pass


def test_writer_requires_destination_and_context(tmp_path):
    with pytest.raises(ValueError, match="at least one"):
        AlertOutputWriter()
    with pytest.raises(TypeError, match="console"):
        AlertOutputWriter(console=object())

    writer = AlertOutputWriter(tmp_path / "alerts.jsonl")
    with pytest.raises(AlertOutputError, match="with block"):
        writer.write(result())


def test_writer_cannot_be_opened_twice(tmp_path):
    writer = AlertOutputWriter(tmp_path / "alerts.jsonl")
    with writer:
        with pytest.raises(AlertOutputError, match="already open"):
            writer.__enter__()
