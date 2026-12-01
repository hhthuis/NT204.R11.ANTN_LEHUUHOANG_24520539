"""Human-readable text and machine-readable JSON security-report output."""

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ids.reports.models import SecurityReport


class ReportOutputError(RuntimeError):
    """A report could not be rendered or written completely."""


@dataclass(frozen=True, slots=True)
class ReportOutputPaths:
    json_path: Path
    text_path: Path


def _report_data(report: SecurityReport) -> dict[str, Any]:
    if not isinstance(report, SecurityReport):
        raise TypeError("report must be a SecurityReport instance")
    try:
        return report.to_dict()
    except (TypeError, ValueError, OverflowError) as error:
        raise ReportOutputError(f"Cannot serialize security report: {error}") from error


def render_json_report(report: SecurityReport) -> str:
    """Return deterministic, UTF-8-friendly JSON with one final newline."""
    data = _report_data(report)
    try:
        return (
            json.dumps(
                data,
                ensure_ascii=False,
                indent=2,
                allow_nan=False,
            )
            + "\n"
        )
    except (TypeError, ValueError) as error:
        raise ReportOutputError(f"Cannot render JSON report: {error}") from error


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ReportOutputError(f"Report {field} must be text")
    return json.dumps(value, ensure_ascii=False)[1:-1]


def _statistics_section(
    lines: list[str],
    title: str,
    values: list[dict[str, Any]],
) -> None:
    lines.extend(("", title))
    if not values:
        lines.append("(none)")
        return
    for index, item in enumerate(values):
        try:
            key = _text(item["key"], f"{title}[{index}].key")
            alert_count = item["alert_count"]
            event_count = item["event_count"]
        except (KeyError, TypeError) as error:
            raise ReportOutputError(f"Invalid {title} statistic") from error
        lines.append(f"- {key}: alerts={alert_count} events={event_count}")


def _time_section(lines: list[str], values: list[dict[str, Any]]) -> None:
    lines.extend(("", "TIME BUCKETS (UTC)"))
    if not values:
        lines.append("(none)")
        return
    for index, item in enumerate(values):
        try:
            start = _text(item["start"], f"time_buckets[{index}].start")
            end = _text(item["end"], f"time_buckets[{index}].end")
            alert_count = item["alert_count"]
            event_count = item["event_count"]
        except (KeyError, TypeError) as error:
            raise ReportOutputError("Invalid time bucket statistic") from error
        lines.append(
            f"- {start} -> {end}: alerts={alert_count} events={event_count}"
        )


def render_text_report(report: SecurityReport) -> str:
    """Return the complete report as deterministic human-readable text."""
    data = _report_data(report)
    try:
        lines = [
            "IDS SECURITY REPORT",
            f"Schema: {_text(data['schema_version'], 'schema_version')}",
            f"Generated: {_text(data['generated_at'], 'generated_at')}",
            "Period: "
            f"{_text(data['from_time'], 'from_time')} -> "
            f"{_text(data['to_time'], 'to_time')} (end exclusive)",
            "Selection policy: "
            f"{_text(data['selection_policy'], 'selection_policy')}",
            f"Top-N: {data['top_n']}",
            "",
            "OVERVIEW",
            f"Total alerts: {data['total_alerts']}",
            f"Total count: {data['total_count']}",
        ]
        sections = (
            ("SEVERITY", data["severity_distribution"]),
            ("SID STATISTICS", data["sid_statistics"]),
            ("CLASSTYPE STATISTICS", data["classtype_statistics"]),
            ("TOP SIDS", data["top_sids"]),
            ("TOP CLASSTYPES", data["top_classtypes"]),
            ("TOP SOURCES", data["top_sources"]),
            ("TOP DESTINATIONS", data["top_destinations"]),
            ("TRANSPORT PROTOCOLS", data["transport_protocols"]),
            ("APPLICATION PROTOCOLS", data["application_protocols"]),
        )
    except (KeyError, TypeError) as error:
        raise ReportOutputError("Security report has an invalid output contract") from error

    for title, values in sections:
        _statistics_section(lines, title, values)
    _time_section(lines, data["time_buckets"])
    return "\n".join(lines) + "\n"


def _path(value: str | Path, field: str) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise ValueError(f"{field} must be a non-empty path")
    return Path(value)


def _same_file(first: Path, second: Path) -> bool:
    if first.resolve(strict=False) == second.resolve(strict=False):
        return True
    try:
        return first.exists() and second.exists() and os.path.samefile(first, second)
    except OSError:
        return False


def _write(path: Path, content: str, label: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as destination:
            destination.write(content)
            destination.flush()
    except (OSError, UnicodeError) as error:
        raise ReportOutputError(f"Cannot write {label} report '{path}': {error}") from error


def write_report_files(
    report: SecurityReport,
    json_path: str | Path,
    text_path: str | Path,
) -> ReportOutputPaths:
    """Render one report and write matching JSON and text files."""
    machine_path = _path(json_path, "json_path")
    human_path = _path(text_path, "text_path")
    if _same_file(machine_path, human_path):
        raise ValueError("JSON and text report paths must be different files")

    json_output = render_json_report(report)
    text_output = render_text_report(report)
    _write(machine_path, json_output, "JSON")
    _write(human_path, text_output, "text")
    return ReportOutputPaths(machine_path, human_path)
