"""BT4 TC10: query by time and multiple optional filters together."""

import json
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC10"


def _alert(data: dict) -> Alert:
    first_seen = datetime.fromisoformat(data["first_seen"])
    return Alert(
        alert_id=data["alert_id"],
        first_seen=first_seen,
        last_seen=first_seen,
        count=1,
        sid=data["sid"],
        rev=1,
        msg=data["reason"],
        severity=AlertSeverity(data["severity"]),
        src_ip=data["src_ip"],
        dst_ip=data["dst_ip"],
        protocol="TCP",
        application_protocol="HTTP",
    )


def _query(data: dict) -> AlertQuery:
    return AlertQuery(
        from_time=datetime.fromisoformat(data["from_time"]),
        to_time=datetime.fromisoformat(data["to_time"]),
        severities=tuple(AlertSeverity(value) for value in data["severities"]),
        sids=tuple(data["sids"]),
        src_ip=data["src_ip"],
        dst_ip=data["dst_ip"],
    )


def run_case() -> tuple[dict, dict]:
    source = json.loads((CASE / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    with TemporaryDirectory(prefix="bt4-tc10-") as directory:
        with SQLiteAlertRepository(Path(directory) / "alerts.db") as repository:
            for item in source["alerts"]:
                repository.create(_alert(item))
            matches = repository.query(_query(source["query"]))

    actual = {
        "match_count": len(matches),
        "matched_alert_ids": [item.alert_id for item in matches],
    }
    (CASE / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return actual, expected


def main() -> int:
    actual, expected = run_case()
    if actual != expected:
        print(f"TC10 FAIL: expected {expected}, got {actual}")
        return 1
    print(
        "TC10 PASS: time, severity, SID, source IP and destination IP "
        "filters were combined with AND"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
