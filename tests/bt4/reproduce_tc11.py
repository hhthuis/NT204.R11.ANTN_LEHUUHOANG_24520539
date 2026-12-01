"""BT4 TC11: total and severity statistics over selected Alert groups."""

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
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC11"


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
        severity=AlertSeverity(data["severity"]),
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol="TCP",
        application_protocol="HTTP",
    )


def run_case() -> tuple[dict, dict]:
    source = json.loads((CASE / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    specification = AlertQuery(
        from_time=datetime.fromisoformat(source["query"]["from_time"]),
        to_time=datetime.fromisoformat(source["query"]["to_time"]),
    )
    generated_at = datetime.fromisoformat(source["generated_at"])

    with TemporaryDirectory(prefix="bt4-tc11-") as directory:
        with SQLiteAlertRepository(Path(directory) / "alerts.db") as repository:
            for item in source["alerts"]:
                repository.create(_alert(item))
            report = ReportGenerator(
                repository,
                ReportConfig(top_n=source["top_n"]),
                clock=lambda: generated_at,
            ).generate(specification)

    saved = report.to_dict()
    actual = {
        "from_time": saved["from_time"],
        "to_time": saved["to_time"],
        "total_alerts": saved["total_alerts"],
        "total_count": saved["total_count"],
        "severity_distribution": saved["severity_distribution"],
    }
    (CASE / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return actual, expected


def main() -> int:
    actual, expected = run_case()
    if actual != expected:
        print(f"TC11 FAIL: expected {expected}, got {actual}")
        return 1
    print(
        "TC11 PASS: 5 Alert groups, 15 aggregated events and all severity "
        "statistics match expected.json"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
