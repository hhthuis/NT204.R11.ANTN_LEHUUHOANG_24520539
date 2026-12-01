import argparse
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path

from scapy.packet import Packet
from scapy.error import Scapy_Exception

from ids.alerts.config import AlertConfig, load_alert_config
from ids.alerts.manager import AlertManager, AlertManagerSummary
from ids.alerts.models import AlertQuery, AlertSeverity
from ids.alerts.output import AlertOutputError, AlertOutputWriter
from ids.alerts.repository import AlertRepositoryError, SQLiteAlertRepository
from ids.capture.live import capture_live, capture_live_periodic, validate_interface
from ids.capture.pcap import read_pcap
from ids.config import ProcessingConfig, load_config
from ids.engine.config import LimitsConfig, load_engine_config
from ids.engine.repository import RuleRepository
from ids.engine.ruleset import RuleSet, build_ruleset
from ids.engine.runtime import EngineRuntime, RuntimeSummary
from ids.models import CaptureSource
from ids.output.jsonl import JsonlWriter
from ids.pipeline import parse_packet
from ids.processing_pipeline import ProcessingPipeline
from ids.reports.generator import ReportGenerationError, ReportGenerator
from ids.reports.models import SecurityReport
from ids.reports.output import ReportOutputError, write_report_files


@dataclass(frozen=True, slots=True)
class RunResult:
    packet_count: int
    flow_count: int
    stopped: bool = False
    detection: RuntimeSummary | None = None  # Only when the Lab 3 engine ran.
    alert: AlertManagerSummary | None = None  # Only when the Lab 4 manager ran.


def _detection_outputs(repository: RuleRepository | None, detections_path) -> list:
    if (repository is None) != (detections_path is None):
        raise ValueError("Detection needs both a rule repository and a detections output path")
    return [] if detections_path is None else [detections_path]


def _open_engine(stack: ExitStack, repository: RuleRepository | None, detections_path,
                 limits: LimitsConfig | None) -> EngineRuntime | None:
    if repository is None:
        return None
    return EngineRuntime(repository, stack.enter_context(JsonlWriter(detections_path)), limits)


def _alert_path(
    config: AlertConfig | None,
    alerts_path,
    alert_console,
    repository: RuleRepository | None,
) -> Path | None:
    if config is None:
        if alerts_path is not None or alert_console is not None:
            raise ValueError("Alert output requires an Alert configuration")
        return None
    if repository is None:
        raise ValueError("Alert processing requires the Core Engine")
    return Path(alerts_path or "output/alerts.jsonl")


def _open_alerts(
    stack: ExitStack,
    config: AlertConfig | None,
    alerts_path: Path | None,
    alert_console,
) -> tuple[AlertManager | None, AlertOutputWriter | None]:
    if config is None:
        return None, None
    repository = stack.enter_context(SQLiteAlertRepository(config.storage.path))
    output = stack.enter_context(
        AlertOutputWriter(alerts_path, alert_console, append=False)
    )
    return AlertManager(config, repository), output


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_output_paths(inputs, outputs) -> None:
    """Reject aliases, symlinks and existing hard links before truncating output."""
    inputs = [Path(path) for path in inputs if path is not None]
    outputs = [Path(path) for path in outputs]
    for index, output in enumerate(outputs):
        if output.is_dir():
            raise ValueError(f"Output path is a directory: {output}")
        for other in inputs + outputs[:index]:
            if output.resolve() == other.resolve() or (output.exists() and other.exists() and output.samefile(other)):
                raise ValueError(f"Output paths must be distinct from inputs and each other: {output}")


def run_processed_pcap(input_path, output_path, flows_path, config: ProcessingConfig | None = None,
                       repository: RuleRepository | None = None, detections_path=None,
                       engine_limits: LimitsConfig | None = None,
                       alert_config: AlertConfig | None = None, alerts_path=None,
                       alert_console=None) -> RunResult:
    """Run Lab 2, optionally followed by Lab 3 detection and Lab 4 alerts."""
    extra = _detection_outputs(repository, detections_path)
    alert_path = _alert_path(alert_config, alerts_path, alert_console, repository)
    alert_outputs = [] if alert_config is None else [alert_config.storage.path, alert_path]
    validate_output_paths(
        [input_path], [output_path, flows_path, *extra, *alert_outputs]
    )
    packets = read_pcap(input_path)
    # Open/validate the PCAP before touching any output, retaining one packet.
    try:
        first = next(packets, None)
        with JsonlWriter(output_path) as events, JsonlWriter(flows_path) as flows, ExitStack() as stack:
            engine = _open_engine(stack, repository, detections_path, engine_limits)
            alert_manager, alert_output = _open_alerts(
                stack, alert_config, alert_path, alert_console
            )
            pipeline = ProcessingPipeline(
                config or ProcessingConfig(),
                events,
                flows,
                engine,
                alert_manager,
                alert_output,
            )
            stopped = False
            try:
                for packet in chain([first] if first is not None else [], packets):
                    pipeline.process(packet, CaptureSource("pcap", Path(input_path).name))
            except KeyboardInterrupt:
                stopped = True
            except Exception:
                pipeline.finish("capture_error")
                raise
            pipeline.finish("capture_stopped" if stopped else "capture_eof")
            return RunResult(
                pipeline.packet_count,
                pipeline.flow_count,
                stopped,
                engine.summary() if engine else None,
                alert_manager.summary() if alert_manager else None,
            )
    finally:
        packets.close()


def run_processed_live(interface, output_path, flows_path, config: ProcessingConfig | None = None,
                       repository: RuleRepository | None = None, detections_path=None,
                       engine_limits: LimitsConfig | None = None,
                       alert_config: AlertConfig | None = None, alerts_path=None,
                       alert_console=None) -> RunResult:
    extra = _detection_outputs(repository, detections_path)
    alert_path = _alert_path(alert_config, alerts_path, alert_console, repository)
    alert_outputs = [] if alert_config is None else [alert_config.storage.path, alert_path]
    validate_interface(interface)
    validate_output_paths(
        [], [output_path, flows_path, *extra, *alert_outputs]
    )
    config = config or ProcessingConfig()
    with JsonlWriter(output_path) as events, JsonlWriter(flows_path) as flows, ExitStack() as stack:
        engine = _open_engine(stack, repository, detections_path, engine_limits)
        alert_manager, alert_output = _open_alerts(
            stack, alert_config, alert_path, alert_console
        )
        pipeline = ProcessingPipeline(
            config,
            events,
            flows,
            engine,
            alert_manager,
            alert_output,
        )
        stopped = False
        try:
            capture_live_periodic(
                interface=interface,
                packet_handler=lambda packet: pipeline.process(packet, CaptureSource("interface", interface)),
                tick_handler=lambda: pipeline.expire(utc_now()),
                interval=config.tracker.expiry_check_interval,
            )
        except KeyboardInterrupt:
            stopped = True
        except Exception:
            pipeline.finish("capture_error", utc_now())
            raise
        pipeline.finish("capture_stopped", utc_now())
        return RunResult(
            pipeline.packet_count,
            pipeline.flow_count,
            stopped,
            engine.summary() if engine else None,
            alert_manager.summary() if alert_manager else None,
        )


def process_packet(
    packet: Packet,
    packet_id: int,
    source: CaptureSource,
    writer: JsonlWriter,
) -> None:
    event = parse_packet(
        packet=packet,
        packet_id=packet_id,
        source=source,
    )
    writer.write(event)


def run_pcap(
    input_path: str | Path,
    output_path: str | Path,
) -> int:
    input_path = Path(input_path)

    source = CaptureSource(
        type="pcap",
        name=input_path.name,
    )

    packet_count = 0

    with JsonlWriter(output_path) as writer:
        for packet_count, packet in enumerate(
            read_pcap(input_path),
            start=1,
        ):
            process_packet(
                packet=packet,
                packet_id=packet_count,
                source=source,
                writer=writer,
            )

    return packet_count


def run_live(
    interface: str,
    output_path: str | Path,
) -> int:
    source = CaptureSource(
        type="interface",
        name=interface,
    )

    packet_count = 0

    with JsonlWriter(output_path) as writer:
        def handle_packet(packet: Packet) -> None:
            nonlocal packet_count

            packet_count += 1
            process_packet(
                packet=packet,
                packet_id=packet_count,
                source=source,
                writer=writer,
            )

        capture_live(
            interface=interface,
            packet_handler=handle_packet,
        )

    return packet_count


def parse_report_timestamp(value: str, field: str) -> datetime:
    """Parse one timezone-aware CLI timestamp; Z is accepted as UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a timezone-aware ISO timestamp")
    try:
        result = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if result.utcoffset() is None:
            raise ValueError
        return result
    except (TypeError, ValueError, OverflowError) as error:
        raise ValueError(
            f"{field} must be a timezone-aware ISO timestamp"
        ) from error


def run_report(
    config: AlertConfig,
    query: AlertQuery,
    json_path: str | Path,
    text_path: str | Path,
) -> SecurityReport:
    """Read an existing Alert repository and write one JSON/text report pair."""
    if not isinstance(config, AlertConfig):
        raise TypeError("config must be an AlertConfig instance")
    repository_path = config.storage.path
    if not repository_path.is_file():
        raise ValueError(f"Alert repository file not found: {repository_path}")
    validate_output_paths([repository_path], [json_path, text_path])
    with SQLiteAlertRepository(repository_path) as repository:
        report = ReportGenerator(repository, config.report).generate(query)
    write_report_files(report, json_path, text_path)
    return report


class IDSArgumentParser(argparse.ArgumentParser):
    """Require capture input for packet modes, but not for offline reports."""

    def parse_args(self, args=None, namespace=None):
        parsed = super().parse_args(args, namespace)
        has_source = parsed.pcap is not None or parsed.interface is not None
        if parsed.mode == "report" and has_source:
            self.error("--pcap and --interface are not used in report mode")
        if parsed.mode != "report" and not has_source:
            self.error(
                f"--mode {parsed.mode} requires exactly one of --pcap or --interface"
            )
        return parsed


def build_argument_parser() -> argparse.ArgumentParser:
    parser = IDSArgumentParser(
        description="IDS packet parser and Decoder/Preprocessor/FlowTracker pipeline"
    )

    source_group = parser.add_mutually_exclusive_group(required=False)

    source_group.add_argument(
        "--pcap",
        help="Path to input PCAP file",
    )

    source_group.add_argument(
        "--interface",
        help="Network interface for live capture",
    )

    parser.add_argument(
        "--output",
        default="output/events.jsonl",
        help="Path to output JSONL file",
    )
    parser.add_argument(
        "--mode",
        choices=("parser", "processed", "detect", "alert", "report"),
        default="parser",
        help=(
            "parser: Lab 1; processed: Lab 2; detect: Lab 2+3; "
            "alert: Lab 2+3+4 Alert; report: read Alert SQLite"
        ),
    )
    parser.add_argument("--config", help="Optional TOML overrides for processed/detect mode")
    parser.add_argument("--flows-output", help="Flow summary JSONL in processed/detect mode (default: output/flows.jsonl)")
    parser.add_argument("--rules", action="append", default=[], metavar="FILE",
                        help="Snort rule file for detect/alert mode; repeatable; added after the engine config's files")
    parser.add_argument("--engine-config", help="Engine TOML for detect/alert mode, e.g. config/engine.toml (default: built-in)")
    parser.add_argument("--detections-output", help="Detection Event JSONL in detect/alert mode (default: output/detections.jsonl)")
    parser.add_argument("--rules-report", help="Optional JSONL with every parsed rule, rule issues and a summary")
    parser.add_argument(
        "--alert-config",
        help="Alert/Report TOML for alert or report mode (default: built-in)",
    )
    parser.add_argument(
        "--alerts-output",
        help="Alert change-log JSONL in alert mode (default: output/alerts.jsonl)",
    )
    parser.add_argument(
        "--alerts-console",
        action="store_true",
        help="Also print concise CREATED/UPDATED Alert lines in alert mode",
    )
    parser.add_argument("--report-from", help="Report start timestamp (inclusive)")
    parser.add_argument("--report-to", help="Report end timestamp (exclusive)")
    parser.add_argument(
        "--report-severity",
        action="append",
        choices=tuple(item.value for item in AlertSeverity),
        default=[],
        help="Report severity filter; repeatable",
    )
    parser.add_argument(
        "--report-sid",
        action="append",
        type=int,
        default=[],
        help="Report SID filter; repeatable",
    )
    parser.add_argument("--report-src-ip", help="Report source IP filter")
    parser.add_argument("--report-dst-ip", help="Report destination IP filter")
    parser.add_argument(
        "--report-json",
        help="Machine-readable report path (default: output/security-report.json)",
    )
    parser.add_argument(
        "--report-text",
        help="Human-readable report path (default: output/security-report.txt)",
    )

    return parser


ENGINE_FLAGS = ("rules", "engine_config", "detections_output", "rules_report")
ALERT_RUN_FLAGS = ("alerts_output", "alerts_console")
REPORT_FLAGS = (
    "report_from",
    "report_to",
    "report_severity",
    "report_sid",
    "report_src_ip",
    "report_dst_ip",
    "report_json",
    "report_text",
)


def prepare_detection(
    args,
    additional_inputs=(),
    additional_outputs=(),
) -> tuple[RuleSet, str]:
    """Load and check the rules, report rule problems, before any output is opened."""
    ruleset = build_ruleset(load_engine_config(args.engine_config), args.rules)
    detections_path = args.detections_output or "output/detections.jsonl"
    inputs = [
        args.pcap,
        args.config,
        args.engine_config,
        *additional_inputs,
        *(rule_file.path for rule_file in ruleset.config.rules.files),
    ]
    outputs = [
        args.output,
        args.flows_output or "output/flows.jsonl",
        detections_path,
        *additional_outputs,
    ]
    validate_output_paths(inputs, outputs + ([args.rules_report] if args.rules_report else []))
    for line in ruleset.warnings():
        print(f"warning: {line}", file=sys.stderr)
    if args.rules_report:
        with JsonlWriter(args.rules_report) as writer:
            for row in ruleset.report_rows():
                writer.write(row)
    return ruleset, detections_path


def print_detection_summary(ruleset: RuleSet, result: RunResult, detections_path) -> None:
    rules, run = ruleset.repository.report, result.detection
    evaluation = run.evaluation
    print(f"Rules: {rules.total} loaded, {rules.active} active, {rules.invalid} invalid, "
          f"{rules.unsupported} unsupported, {rules.disabled} disabled, "
          f"{rules.superseded + rules.duplicates} duplicate SID")
    print(f"Detection: {run.detections_written} detections; {evaluation['events_evaluated']} events evaluated, "
          f"{run.events_rejected} rejected by the adapter; {evaluation['candidates']} candidate checks, "
          f"{evaluation['matches']} matches, {evaluation['skipped']} skipped. Detections: {detections_path}")


def print_alert_summary(
    result: RunResult,
    config: AlertConfig,
    alerts_path: str | Path,
) -> None:
    run = result.alert
    print(
        f"Alert: {run.alerts_created} created, {run.alerts_aggregated} updated, "
        f"{run.events_filtered} filtered, {run.events_rejected} rejected, "
        f"{run.processing_failures} processing failures. "
        f"Repository: {config.storage.path}. Output: {alerts_path}"
    )


def main() -> int:
    parser = build_argument_parser()
    args = parser.parse_args()

    try:
        has_source = args.pcap is not None or args.interface is not None

        if args.mode == "report":
            if has_source:
                raise ValueError("--pcap and --interface are not used in report mode")
            if any(getattr(args, name) for name in ENGINE_FLAGS):
                raise ValueError("Detection rule options are not used in report mode")
            if any(getattr(args, name) for name in ALERT_RUN_FLAGS):
                raise ValueError("--alerts-output/--alerts-console require --mode alert")
            if args.config is not None or args.flows_output is not None:
                raise ValueError("--config and --flows-output are not used in report mode")
            if args.report_from is None or args.report_to is None:
                raise ValueError("report mode requires --report-from and --report-to")

            alert_config = load_alert_config(args.alert_config)
            query = AlertQuery(
                from_time=parse_report_timestamp(args.report_from, "--report-from"),
                to_time=parse_report_timestamp(args.report_to, "--report-to"),
                severities=tuple(
                    AlertSeverity(value) for value in args.report_severity
                ),
                sids=tuple(args.report_sid),
                src_ip=args.report_src_ip,
                dst_ip=args.report_dst_ip,
            )
            json_path = args.report_json or "output/security-report.json"
            text_path = args.report_text or "output/security-report.txt"
            validate_output_paths(
                [args.alert_config, alert_config.storage.path],
                [json_path, text_path],
            )
            report = run_report(alert_config, query, json_path, text_path)
            print(
                f"Report: {report.total_alerts} alert groups, "
                f"{report.total_count} aggregated events. "
                f"JSON: {json_path}. Text: {text_path}"
            )
            return 0

        if not has_source:
            raise ValueError(
                f"--mode {args.mode} requires exactly one of --pcap or --interface"
            )
        if any(getattr(args, name) for name in REPORT_FLAGS):
            raise ValueError("Report query/output options require --mode report")
        if args.mode not in ("detect", "alert") and any(
            getattr(args, name) for name in ENGINE_FLAGS
        ):
            raise ValueError(
                "--rules, --engine-config, --detections-output and --rules-report "
                "require --mode detect or --mode alert"
            )
        if args.mode != "alert" and (
            args.alert_config is not None
            or any(getattr(args, name) for name in ALERT_RUN_FLAGS)
        ):
            raise ValueError(
                "--alert-config, --alerts-output and --alerts-console "
                "require --mode alert or --mode report"
            )

        if args.mode in ("processed", "detect", "alert"):
            config = load_config(args.config)
            flows_path = args.flows_output or "output/flows.jsonl"
            alert_config = (
                load_alert_config(args.alert_config)
                if args.mode == "alert"
                else None
            )
            alerts_path = (
                args.alerts_output or "output/alerts.jsonl"
                if alert_config is not None
                else None
            )
            alert_inputs = [args.alert_config] if alert_config is not None else []
            alert_outputs = (
                [alert_config.storage.path, alerts_path]
                if alert_config is not None
                else []
            )
            validate_output_paths(
                [args.pcap, args.config, *alert_inputs],
                [args.output, flows_path, *alert_outputs],
            )
            ruleset, detections_path = (
                prepare_detection(args, alert_inputs, alert_outputs)
                if args.mode in ("detect", "alert")
                else (None, None)
            )
            engine = {} if ruleset is None else {"repository": ruleset.repository, "detections_path": detections_path,
                                                 "engine_limits": ruleset.config.limits}
            alert_runtime = (
                {
                    "alert_config": alert_config,
                    "alerts_path": alerts_path,
                    "alert_console": sys.stdout if args.alerts_console else None,
                }
                if alert_config is not None
                else {}
            )
            if args.pcap is not None:
                result = run_processed_pcap(
                    args.pcap,
                    args.output,
                    flows_path,
                    config,
                    **engine,
                    **alert_runtime,
                )
            else:
                result = run_processed_live(
                    args.interface,
                    args.output,
                    flows_path,
                    config,
                    **engine,
                    **alert_runtime,
                )
            print(f"Processed {result.packet_count} packets, wrote {result.flow_count} flow summaries. "
                  f"Events: {args.output}. Flows: {flows_path}")
            if ruleset is not None:
                print_detection_summary(ruleset, result, detections_path)
            if alert_config is not None:
                print_alert_summary(result, alert_config, alerts_path)
            return 0
        if args.config is not None or args.flows_output is not None:
            raise ValueError(
                "--config and --flows-output require --mode processed, detect or alert"
            )
        validate_output_paths([args.pcap], [args.output])
        if args.pcap is not None:
            packet_count = run_pcap(
                input_path=args.pcap,
                output_path=args.output,
            )
        else:
            packet_count = run_live(
                interface=args.interface,
                output_path=args.output,
            )
    except (
        OSError,
        ValueError,
        Scapy_Exception,
        AlertOutputError,
        AlertRepositoryError,
        ReportGenerationError,
        ReportOutputError,
    ) as error:
        parser.error(str(error))

    print(
        f"Processed {packet_count} packets. "
        f"Output: {args.output}"
    )

    return 0
