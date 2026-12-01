"""Shared reproducible runner for BT4 Alert Manager cases TC01/03/04/05."""

import json
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from ids.alerts.config import load_alert_config
from ids.alerts.manager import AlertManager
from ids.alerts.repository import SQLiteAlertRepository
from ids.engine.models import DetectionEvent, MatchResult, MatchStatus
from ids.flows.models import Endpoint, FlowProtocol


def _endpoint(value):
    if value is None:
        return None
    return Endpoint(value.get("ip"), value.get("port"))


def _event(data: dict) -> DetectionEvent:
    timestamp = data.get("timestamp")
    if isinstance(timestamp, str):
        timestamp = datetime.fromisoformat(timestamp)
    protocol = data.get("protocol")
    try:
        protocol = FlowProtocol(protocol)
    except (TypeError, ValueError):
        pass
    sid, rev = data.get("sid"), data.get("rev")
    match = MatchResult(
        data.get("match_sid", sid),
        data.get("match_rev", rev),
        MatchStatus(data.get("match_status", "MATCH")),
        checks=("header",),
    )
    return DetectionEvent(
        timestamp=timestamp,
        sid=sid,
        rev=rev,
        msg=data.get("msg"),
        src=_endpoint(data.get("src")),
        dst=_endpoint(data.get("dst")),
        protocol=protocol,
        application_protocol=data.get("application_protocol"),
        flow_id=data.get("flow_id"),
        match=match,
        priority=data.get("priority"),
        classtype=data.get("classtype"),
        packet_id=data.get("packet_id"),
    )


def _alert(alert) -> dict | None:
    if alert is None:
        return None
    data = alert.to_dict()
    return {
        "alert_id": data["alert_id"],
        "first_seen": data["first_seen"],
        "last_seen": data["last_seen"],
        "count": data["count"],
        "sid": data["sid"],
        "rev": data["rev"],
        "msg": data["msg"],
        "severity": data["severity"],
        "src_ip": data["src_ip"],
        "src_ports": data["src_ports"],
        "dst_ip": data["dst_ip"],
        "dst_ports": data["dst_ports"],
        "protocol": data["protocol"],
        "application_protocol": data["application_protocol"],
        "priority": data["priority"],
        "classtype": data["classtype"],
        "flow_ids": data["flow_ids"],
        "packet_ids": data["packet_ids"],
    }


def run_manager_case(case: Path, label: str) -> tuple[dict, dict]:
    config = load_alert_config(case / "input.toml")
    inputs = json.loads((case / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    sequence = iter(
        f"00000000-0000-4000-8000-{index:012d}" for index in range(1, 100)
    )

    with TemporaryDirectory(prefix=f"bt4-{label.lower()}-") as directory:
        with SQLiteAlertRepository(Path(directory) / "alerts.db") as repository:
            manager = AlertManager(config, repository, sequence.__next__)
            results = []
            for data in inputs:
                result = manager.handle(_event(data))
                results.append(
                    {
                        "status": result.status.value,
                        "code": result.code,
                        "reason": result.reason,
                        "alert": _alert(result.alert),
                    }
                )
            stored = [_alert(alert) for alert in repository.list_all()]
            identifiers = [alert["alert_id"] for alert in stored]
            actual = {
                "results": results,
                "repository_count": repository.count(),
                "stored_alerts": stored,
                "alert_ids_unique": len(identifiers) == len(set(identifiers)),
                "alert_ids_are_uuid": all(
                    str(UUID(identifier)) == identifier for identifier in identifiers
                ),
                "summary": manager.summary().to_dict(),
            }

    (case / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return actual, expected


def case_main(case: Path, label: str) -> int:
    actual, expected = run_manager_case(case, label)
    for index, result in enumerate(actual["results"], 1):
        print(
            f"event={index} status={result['status']:<10} "
            f"code={result['code'] or '-'}"
        )
    if actual != expected:
        print(f"{label} FAIL: actual.json differs from expected.json")
        return 1
    print(
        f"{label} PASS: repository_count={actual['repository_count']}, "
        f"unique_ids={actual['alert_ids_unique']}"
    )
    return 0
