"""BT4 TC12: deterministic Top-N SID and source/destination IP statistics."""

import json
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ids.alerts.config import ReportConfig
from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.reports.generator import ReportGenerator


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC12"


def _alert(data: dict) -> Alert:
    first_seen = datetime.fromisoformat(data["first_seen"])
    return Alert(
        alert_id=data["alert_id"],
        first_seen=first_seen,
        last_seen=first_seen,
        count=data["count"],
        sid=data["sid"],
        rev=1,
        msg=data["description"],
        severity=AlertSeverity.HIGH,
        src_ip=data["src_ip"],
        dst_ip=data["dst_ip"],
        protocol="TCP",
        application_protocol="HTTP",
        classtype=data["classtype"],
    )


def run_case() -> tuple[dict, dict]:
    source = json.loads((CASE / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    specification = AlertQuery(
        from_time=datetime.fromisoformat(source["query"]["from_time"]),
        to_time=datetime.fromisoformat(source["query"]["to_time"]),
    )
    generated_at = datetime.fromisoformat(source["generated_at"])

    with TemporaryDirectory(prefix="bt4-tc12-") as directory:
        with SQLiteAlertRepository(Path(directory) / "alerts.db") as repository:
            for item in source["alerts"]:
                repository.create(_alert(item))
            report = ReportGenerator(
                repository,
                ReportConfig(top_n=source["top_n"]),
                clock=lambda: generated_at,
            ).generate(specification)

    saved = report.to_dict()
    fields = (
        "sid_statistics",
        "classtype_statistics",
        "top_sids",
        "top_classtypes",
        "top_sources",
        "top_destinations",
    )
    actual = {field: saved[field] for field in fields}
    (CASE / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return actual, expected


def main() -> int:
    actual, expected = run_case()
    if actual != expected:
        print(f"TC12 FAIL: expected {expected}, got {actual}")
        return 1
    print(
        "TC12 PASS: Top-2 SID, classtype, source IP and destination IP "
        "match expected deterministic rankings"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
