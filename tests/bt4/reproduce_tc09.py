"""BT4 TC09: persist and reload an Alert without losing essential fields."""

import json
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ids.alerts.models import Alert, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC09"


def _alert(data: dict) -> Alert:
    return Alert(
        alert_id=data["alert_id"],
        first_seen=datetime.fromisoformat(data["first_seen"]),
        last_seen=datetime.fromisoformat(data["last_seen"]),
        count=data["count"],
        sid=data["sid"],
        rev=data["rev"],
        msg=data["msg"],
        severity=AlertSeverity(data["severity"]),
        src_ip=data["src_ip"],
        dst_ip=data["dst_ip"],
        protocol=data["protocol"],
        application_protocol=data["application_protocol"],
        priority=data["priority"],
        classtype=data["classtype"],
        src_ports=tuple(data["src_ports"]),
        dst_ports=tuple(data["dst_ports"]),
        flow_ids=tuple(data["flow_ids"]),
        packet_ids=tuple(data["packet_ids"]),
    )


def run_case() -> tuple[dict, dict]:
    source = json.loads((CASE / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    original = _alert(source)

    with TemporaryDirectory(prefix="bt4-tc09-") as directory:
        database = Path(directory) / "alerts.db"
        with SQLiteAlertRepository(database) as repository:
            repository.create(original)
        with SQLiteAlertRepository(database) as reopened:
            saved = reopened.get(original.alert_id)
            if saved is None:
                raise AssertionError("Persisted alert was not found after reopen")
            actual = saved.to_dict()

    (CASE / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return actual, expected


def main() -> int:
    actual, expected = run_case()
    if actual != expected:
        print("TC09 FAIL: reloaded Alert differs from expected.json")
        return 1
    print(
        "TC09 PASS: persisted and reloaded all "
        f"{len(actual)} Alert fields without loss"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
