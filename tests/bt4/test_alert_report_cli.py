import json
import sys
from datetime import datetime, timezone

import pytest
from scapy.all import Ether, IP, Raw, TCP, wrpcap

from ids import cli
from ids.alerts.config import AlertConfig, StorageConfig
from ids.alerts.models import AlertQuery
from ids.alerts.repository import SQLiteAlertRepository
from ids.config import ProcessingConfig
from ids.engine.repository import RuleRepository
from ids.processing_pipeline import ProcessingPipeline


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def make_http_pcap(path):
    packets = []
    for index, target in enumerate((b"/first", b"/second")):
        packet = (
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / IP(src="10.0.0.2", dst="10.0.0.1")
            / TCP(sport=51000, dport=80, flags="PA", seq=1 + index * 100)
            / Raw(b"GET " + target + b" HTTP/1.1\r\nHost: test.local\r\n\r\n")
        )
        packet.time = BASE.timestamp() + index
        packets.append(packet)
    wrpcap(str(path), packets)


def write_alert_config(path):
    path.write_text(
        '[storage]\npath="alerts.db"\n[report]\ntop_n=2\n',
        encoding="utf-8",
    )


def run_main(monkeypatch, *arguments):
    monkeypatch.setattr(sys, "argv", ["main.py", *map(str, arguments)])
    return cli.main()


def test_alert_capture_then_independent_report_cli(tmp_path, monkeypatch, capsys):
    pcap = tmp_path / "input.pcap"
    rules = tmp_path / "input.rules"
    alert_config = tmp_path / "alerts.toml"
    make_http_pcap(pcap)
    rules.write_text(
        'alert tcp any any -> any 80 (msg:"HTTP GET"; content:"GET"; '
        "classtype:web-application-attack; priority:2; sid:160001; rev:1;)\n",
        encoding="utf-8",
    )
    write_alert_config(alert_config)

    events = tmp_path / "events.jsonl"
    flows = tmp_path / "flows.jsonl"
    detections = tmp_path / "detections.jsonl"
    alert_log = tmp_path / "alert-log.jsonl"
    assert run_main(
        monkeypatch,
        "--mode",
        "alert",
        "--pcap",
        pcap,
        "--rules",
        rules,
        "--alert-config",
        alert_config,
        "--output",
        events,
        "--flows-output",
        flows,
        "--detections-output",
        detections,
        "--alerts-output",
        alert_log,
        "--alerts-console",
    ) == 0
    capture_output = capsys.readouterr().out

    assert len(rows(events)) == 2
    assert len(rows(flows)) == 1
    assert len(rows(detections)) == 2
    changes = rows(alert_log)
    assert [item["action"] for item in changes] == ["created", "updated"]
    assert changes[0]["alert_id"] == changes[1]["alert_id"]
    assert [item["count"] for item in changes] == [1, 2]
    assert capture_output.count("[CREATED]") == 1
    assert capture_output.count("[UPDATED]") == 1
    assert "Alert: 1 created, 1 updated, 0 filtered, 0 rejected" in capture_output

    database = tmp_path / "alerts.db"
    with SQLiteAlertRepository(database) as repository:
        assert repository.count() == 1
        (saved,) = repository.list_all()
        assert saved.count == 2
        assert saved.first_seen == BASE
        assert saved.last_seen == BASE.replace(second=1)

    report_json = tmp_path / "security-report.json"
    report_text = tmp_path / "security-report.txt"
    assert run_main(
        monkeypatch,
        "--mode",
        "report",
        "--alert-config",
        alert_config,
        "--report-from",
        "2026-12-01T09:00:00+07:00",
        "--report-to",
        "2026-12-01T11:00:00+07:00",
        "--report-severity",
        "HIGH",
        "--report-sid",
        "160001",
        "--report-src-ip",
        "10.0.0.2",
        "--report-json",
        report_json,
        "--report-text",
        report_text,
    ) == 0
    report_output = capsys.readouterr().out
    machine = json.loads(report_json.read_text(encoding="utf-8"))

    assert machine["total_alerts"] == 1
    assert machine["total_count"] == 2
    assert machine["severity_distribution"] == [
        {"key": "HIGH", "alert_count": 1, "event_count": 2}
    ]
    assert "Total alerts: 1\nTotal count: 2" in report_text.read_text(
        encoding="utf-8"
    )
    assert "Report: 1 alert groups, 2 aggregated events" in report_output


def test_direct_alert_runtime_requires_engine_and_config(tmp_path):
    alert_config = AlertConfig(storage=StorageConfig(path=tmp_path / "alerts.db"))

    with pytest.raises(ValueError, match="Core Engine"):
        cli.run_processed_pcap(
            tmp_path / "input.pcap",
            tmp_path / "events",
            tmp_path / "flows",
            alert_config=alert_config,
        )
    with pytest.raises(ValueError, match="configuration"):
        cli.run_processed_pcap(
            tmp_path / "input.pcap",
            tmp_path / "events",
            tmp_path / "flows",
            repository=RuleRepository([]),
            detections_path=tmp_path / "detections",
            alerts_path=tmp_path / "alerts",
        )


def test_alert_mode_preserves_lab2_and_lab3_output_bytes(
    tmp_path, monkeypatch, capsys
):
    pcap = tmp_path / "input.pcap"
    rules = tmp_path / "input.rules"
    alert_config = tmp_path / "alerts.toml"
    make_http_pcap(pcap)
    rules.write_text(
        'alert tcp any any -> any 80 (msg:"HTTP GET"; content:"GET"; '
        "sid:160002; rev:1;)\n",
        encoding="utf-8",
    )
    write_alert_config(alert_config)

    assert run_main(
        monkeypatch,
        "--mode",
        "alert",
        "--pcap",
        pcap,
        "--rules",
        rules,
        "--alert-config",
        alert_config,
        "--output",
        tmp_path / "alert-events",
        "--flows-output",
        tmp_path / "alert-flows",
        "--detections-output",
        tmp_path / "alert-detections",
        "--alerts-output",
        tmp_path / "alert-log",
    ) == 0
    capsys.readouterr()
    assert run_main(
        monkeypatch,
        "--mode",
        "detect",
        "--pcap",
        pcap,
        "--rules",
        rules,
        "--output",
        tmp_path / "detect-events",
        "--flows-output",
        tmp_path / "detect-flows",
        "--detections-output",
        tmp_path / "detect-detections",
    ) == 0

    for name in ("events", "flows", "detections"):
        assert (tmp_path / f"alert-{name}").read_bytes() == (
            tmp_path / f"detect-{name}"
        ).read_bytes()


def test_processing_pipeline_rejects_incomplete_alert_wiring():
    class Sink:
        def write(self, value):
            pass

    with pytest.raises(ValueError, match="Core Engine"):
        ProcessingPipeline(
            ProcessingConfig(),
            Sink(),
            Sink(),
            alert_manager=object(),
        )
    with pytest.raises(ValueError, match="Alert Manager"):
        ProcessingPipeline(
            ProcessingConfig(),
            Sink(),
            Sink(),
            alert_output=object(),
        )


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (("--mode", "report", "--report-from", "2026-12-01T00:00:00Z"), "requires"),
        (
            (
                "--mode",
                "report",
                "--report-from",
                "2026-12-01T00:00:00",
                "--report-to",
                "2026-12-02T00:00:00Z",
            ),
            "timezone-aware",
        ),
    ],
)
def test_report_cli_rejects_missing_or_naive_time(
    tmp_path, monkeypatch, capsys, arguments, message
):
    config = tmp_path / "alerts.toml"
    write_alert_config(config)

    with pytest.raises(SystemExit) as error:
        run_main(monkeypatch, *arguments, "--alert-config", config)

    assert error.value.code == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "security-report.json").exists()


def test_report_cli_rejects_missing_repository_without_creating_outputs(
    tmp_path, monkeypatch, capsys
):
    config = tmp_path / "alerts.toml"
    output = tmp_path / "report.json"
    write_alert_config(config)

    with pytest.raises(SystemExit) as error:
        run_main(
            monkeypatch,
            "--mode",
            "report",
            "--alert-config",
            config,
            "--report-from",
            "2026-12-01T00:00:00Z",
            "--report-to",
            "2026-12-02T00:00:00Z",
            "--report-json",
            output,
            "--report-text",
            tmp_path / "report.txt",
        )

    assert error.value.code == 2
    assert "repository file not found" in capsys.readouterr().err
    assert not output.exists()
    assert not (tmp_path / "alerts.db").exists()


@pytest.mark.parametrize(
    ("mode", "flag", "value"),
    [
        ("detect", "--alert-config", "alerts.toml"),
        ("processed", "--alerts-output", "alerts.jsonl"),
        ("alert", "--report-from", "2026-12-01T00:00:00Z"),
    ],
)
def test_lab4_flags_are_restricted_to_their_modes(
    monkeypatch, capsys, mode, flag, value
):
    with pytest.raises(SystemExit) as error:
        run_main(monkeypatch, "--mode", mode, "--pcap", "missing", flag, value)

    assert error.value.code == 2
    assert "require --mode" in capsys.readouterr().err


def test_alert_output_collision_is_rejected_before_pcap_is_modified(
    tmp_path, monkeypatch
):
    pcap = tmp_path / "input.pcap"
    rules = tmp_path / "input.rules"
    config = tmp_path / "alerts.toml"
    make_http_pcap(pcap)
    original = pcap.read_bytes()
    rules.write_text(
        'alert tcp any any -> any 80 (msg:"GET"; content:"GET"; sid:1; rev:1;)\n',
        encoding="utf-8",
    )
    write_alert_config(config)

    with pytest.raises(SystemExit):
        run_main(
            monkeypatch,
            "--mode",
            "alert",
            "--pcap",
            pcap,
            "--rules",
            rules,
            "--alert-config",
            config,
            "--alerts-output",
            pcap,
        )

    assert pcap.read_bytes() == original
