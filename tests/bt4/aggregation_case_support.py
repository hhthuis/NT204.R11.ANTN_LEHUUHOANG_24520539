"""Shared reproducible runner for BT4 aggregation cases TC06-TC08."""

import json
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ids.alerts.aggregation import AlertAggregator
from ids.alerts.config import load_alert_config
from ids.alerts.repository import SQLiteAlertRepository
from ids.alerts.severity import map_priority_to_severity
from ids.alerts.validation import NormalizedDetection


def _detection(data: dict) -> NormalizedDetection:
    return NormalizedDetection(
        timestamp=datetime.fromisoformat(data["timestamp"]),
        sid=data["sid"],
        rev=data["rev"],
        msg=data["msg"],
        src_ip=data["src_ip"],
        src_port=data["src_port"],
        dst_ip=data["dst_ip"],
        dst_port=data["dst_port"],
        protocol=data["protocol"],
        application_protocol=data["application_protocol"],
        priority=data.get("priority"),
        classtype=data.get("classtype"),
        flow_id=data.get("flow_id"),
        packet_id=data.get("packet_id"),
    )


def _summary(alert) -> dict:
    data = alert.to_dict()
    return {
        "alert_id": data["alert_id"],
        "first_seen": data["first_seen"],
        "last_seen": data["last_seen"],
        "count": data["count"],
        "sid": data["sid"],
        "src_ip": data["src_ip"],
        "dst_ip": data["dst_ip"],
        "severity": data["severity"],
        "src_ports": data["src_ports"],
        "flow_ids": data["flow_ids"],
        "packet_ids": data["packet_ids"],
    }


def run_aggregation_case(case: Path, label: str) -> tuple[dict, dict]:
    config = load_alert_config(case / "input.toml")
    inputs = json.loads((case / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    sequence = iter(f"{label.lower()}-group-{index}" for index in range(1, 100))

    with TemporaryDirectory(prefix=f"bt4-{label.lower()}-") as directory:
        with SQLiteAlertRepository(Path(directory) / "alerts.db") as repository:
            aggregator = AlertAggregator(
                repository, config.aggregation, sequence.__next__
            )
            results = []
            for item in inputs:
                detection = _detection(item)
                severity = map_priority_to_severity(
                    detection.priority, config.severity
                )
                result = aggregator.process(detection, severity)
                results.append(
                    {
                        "status": result.status.value,
                        "alert_id": result.alert.alert_id,
                        "count": result.alert.count,
                    }
                )
            groups = [_summary(alert) for alert in repository.list_all()]

    actual = {"results": results, "groups": groups}
    (case / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return actual, expected


def case_main(case: Path, label: str) -> int:
    actual, expected = run_aggregation_case(case, label)
    for index, result in enumerate(actual["results"], 1):
        print(
            f"event={index} status={result['status']:<10} "
            f"alert_id={result['alert_id']} count={result['count']}"
        )
    if actual != expected:
        print(f"{label} FAIL: actual.json differs from expected.json")
        return 1
    print(
        f"{label} PASS: {len(actual['results'])} events produced "
        f"{len(actual['groups'])} expected groups"
    )
    return 0
