import json
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.reports.models import ReportStatistic, SecurityReport, TimeBucketStatistic
from ids.reports.output import (
    ReportOutputError,
    render_json_report,
    render_text_report,
    write_report_files,
)


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def report(**changes) -> SecurityReport:
    item = SecurityReport(
        generated_at=BASE + timedelta(hours=2),
        from_time=BASE,
        to_time=BASE + timedelta(hours=1),
        top_n=2,
        total_alerts=2,
        total_count=5,
        severity_distribution=(ReportStatistic("HIGH", 2, 5),),
        sid_statistics=(ReportStatistic("100001", 2, 5),),
        classtype_statistics=(ReportStatistic("web", 2, 5),),
        top_sids=(ReportStatistic("100001", 2, 5),),
        top_classtypes=(ReportStatistic("web", 2, 5),),
        top_sources=(ReportStatistic("192.0.2.10", 2, 5),),
        top_destinations=(ReportStatistic("198.51.100.20", 2, 5),),
        transport_protocols=(ReportStatistic("TCP", 2, 5),),
        application_protocols=(ReportStatistic("HTTP", 2, 5),),
        time_buckets=(
            TimeBucketStatistic(BASE, BASE + timedelta(hours=1), 2, 5),
        ),
    )
    return replace(item, **changes)


def test_json_output_round_trips_complete_report_contract():
    original = report()
    rendered = render_json_report(original)

    assert json.loads(rendered) == original.to_dict()
    assert rendered.endswith("\n")
    assert '"selection_policy": "first_seen_in_range"' in rendered


def test_text_output_contains_period_overview_and_every_statistics_section():
    rendered = render_text_report(report())

    assert rendered.startswith("IDS SECURITY REPORT\n")
    assert "Period: 2026-12-01T03:00:00.000000Z -> " in rendered
    assert "Total alerts: 2\nTotal count: 5" in rendered
    for heading in (
        "SEVERITY",
        "SID STATISTICS",
        "CLASSTYPE STATISTICS",
        "TOP SIDS",
        "TOP CLASSTYPES",
        "TOP SOURCES",
        "TOP DESTINATIONS",
        "TRANSPORT PROTOCOLS",
        "APPLICATION PROTOCOLS",
        "TIME BUCKETS (UTC)",
    ):
        assert f"\n{heading}\n" in rendered
    assert "- HIGH: alerts=2 events=5" in rendered
    assert "2026-12-01T03:00:00.000000Z -> " in rendered


def test_empty_report_is_still_readable_and_machine_valid():
    empty = report(
        total_alerts=0,
        total_count=0,
        severity_distribution=(),
        sid_statistics=(),
        classtype_statistics=(),
        top_sids=(),
        top_classtypes=(),
        top_sources=(),
        top_destinations=(),
        transport_protocols=(),
        application_protocols=(),
        time_buckets=(),
    )

    assert json.loads(render_json_report(empty))["total_alerts"] == 0
    text = render_text_report(empty)
    assert "Total alerts: 0\nTotal count: 0" in text
    assert text.count("(none)") == 10


def test_text_escapes_control_characters_in_group_keys():
    unsafe = report(
        classtype_statistics=(ReportStatistic("line one\nline two\x1b", 1, 1),)
    )

    rendered = render_text_report(unsafe)

    assert "line one\\nline two\\u001b" in rendered
    assert "line one\nline two" not in rendered


def test_writer_creates_nested_json_and_text_with_exact_renderer_content(tmp_path):
    original = report()
    json_path = tmp_path / "machine" / "report.json"
    text_path = tmp_path / "human" / "report.txt"

    paths = write_report_files(original, json_path, text_path)

    assert paths.json_path == json_path
    assert paths.text_path == text_path
    assert json_path.read_text(encoding="utf-8") == render_json_report(original)
    assert text_path.read_text(encoding="utf-8") == render_text_report(original)


def test_writer_rejects_same_or_hardlinked_output_paths(tmp_path):
    path = tmp_path / "report"
    with pytest.raises(ValueError, match="different"):
        write_report_files(report(), path, path)

    first = tmp_path / "first"
    second = tmp_path / "second"
    first.write_text("existing", encoding="utf-8")
    os.link(first, second)
    with pytest.raises(ValueError, match="different"):
        write_report_files(report(), first, second)


def test_output_validates_report_and_paths(tmp_path):
    with pytest.raises(TypeError, match="SecurityReport"):
        render_json_report(object())
    with pytest.raises(ValueError, match="json_path"):
        write_report_files(report(), "", tmp_path / "report.txt")
    with pytest.raises(ValueError, match="text_path"):
        write_report_files(report(), tmp_path / "report.json", None)


def test_naive_report_timestamp_is_a_render_error():
    invalid = report(generated_at=datetime(2026, 12, 1, 5))

    with pytest.raises(ReportOutputError, match="timezone"):
        render_json_report(invalid)
    with pytest.raises(ReportOutputError, match="timezone"):
        render_text_report(invalid)


def test_file_write_failure_is_reported(tmp_path):
    directory = tmp_path / "is-a-directory"
    directory.mkdir()

    with pytest.raises(ReportOutputError, match="Cannot write JSON"):
        write_report_files(report(), directory, tmp_path / "report.txt")
