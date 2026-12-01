"""BT4 TC14: matching human-readable and JSON report files."""

import json
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ids.alerts.config import ReportConfig
from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.reports.generator import ReportGenerator
from ids.reports.output import write_report_files


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC14"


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
        src_ip=data["src_ip"],
        dst_ip=data["dst_ip"],
        protocol=data["protocol"],
        application_protocol=data["application_protocol"],
        classtype=data["classtype"],
    )


def _text_matches_json(data: dict, text: str) -> bool:
    required = [
        f"Generated: {data['generated_at']}",
        f"Period: {data['from_time']} -> {data['to_time']} (end exclusive)",
        f"Top-N: {data['top_n']}",
        f"Total alerts: {data['total_alerts']}",
        f"Total count: {data['total_count']}",
    ]
    for field in (
        "severity_distribution",
        "sid_statistics",
        "classtype_statistics",
        "top_sids",
        "top_classtypes",
        "top_sources",
        "top_destinations",
        "transport_protocols",
        "application_protocols",
    ):
        required.extend(
            f"- {item['key']}: alerts={item['alert_count']} events={item['event_count']}"
            for item in data[field]
        )
    required.extend(
        f"- {item['start']} -> {item['end']}: "
        f"alerts={item['alert_count']} events={item['event_count']}"
        for item in data["time_buckets"]
    )
    return all(line in text for line in required)


def run_case() -> tuple[dict, dict, str, str, bool]:
    source = json.loads((CASE / "input.json").read_text(encoding="utf-8"))
    expected_json = json.loads(
        (CASE / "expected-report.json").read_text(encoding="utf-8")
    )
    expected_text = (CASE / "expected-report.txt").read_text(encoding="utf-8")
    specification = AlertQuery(
        from_time=datetime.fromisoformat(source["query"]["from_time"]),
        to_time=datetime.fromisoformat(source["query"]["to_time"]),
    )
    generated_at = datetime.fromisoformat(source["generated_at"])

    with TemporaryDirectory(prefix="bt4-tc14-") as directory:
        with SQLiteAlertRepository(Path(directory) / "alerts.db") as repository:
            for item in source["alerts"]:
                repository.create(_alert(item))
            report = ReportGenerator(
                repository,
                ReportConfig(top_n=source["top_n"]),
                clock=lambda: generated_at,
            ).generate(specification)

        write_report_files(
            report,
            CASE / "actual-report.json",
            CASE / "actual-report.txt",
        )

    actual_json = json.loads(
        (CASE / "actual-report.json").read_text(encoding="utf-8")
    )
    actual_text = (CASE / "actual-report.txt").read_text(encoding="utf-8")
    return (
        actual_json,
        expected_json,
        actual_text,
        expected_text,
        _text_matches_json(actual_json, actual_text),
    )


def main() -> int:
    actual_json, expected_json, actual_text, expected_text, consistent = run_case()
    if actual_json != expected_json:
        print("TC14 FAIL: JSON report differs from expected-report.json")
        return 1
    if actual_text != expected_text:
        print("TC14 FAIL: text report differs from expected-report.txt")
        return 1
    if not consistent:
        print("TC14 FAIL: human-readable values are inconsistent with JSON")
        return 1
    print("TC14 PASS: complete JSON and text reports are mutually consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
