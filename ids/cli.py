import argparse
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path

from scapy.packet import Packet
from scapy.error import Scapy_Exception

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


@dataclass(frozen=True, slots=True)
class RunResult:
    packet_count: int
    flow_count: int
    stopped: bool = False
    detection: RuntimeSummary | None = None  # Only when the Lab 3 engine ran.


def _detection_outputs(repository: RuleRepository | None, detections_path) -> list:
    if (repository is None) != (detections_path is None):
        raise ValueError("Detection needs both a rule repository and a detections output path")
    return [] if detections_path is None else [detections_path]


def _open_engine(stack: ExitStack, repository: RuleRepository | None, detections_path,
                 limits: LimitsConfig | None) -> EngineRuntime | None:
    if repository is None:
        return None
    return EngineRuntime(repository, stack.enter_context(JsonlWriter(detections_path)), limits)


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
                       engine_limits: LimitsConfig | None = None) -> RunResult:
    """With repository and detections_path the Lab 3 engine runs after tracking."""
    extra = _detection_outputs(repository, detections_path)
    validate_output_paths([input_path], [output_path, flows_path, *extra])
    packets = read_pcap(input_path)
    # Open/validate the PCAP before touching any output, retaining one packet.
    try:
        first = next(packets, None)
        with JsonlWriter(output_path) as events, JsonlWriter(flows_path) as flows, ExitStack() as stack:
            engine = _open_engine(stack, repository, detections_path, engine_limits)
            pipeline = ProcessingPipeline(config or ProcessingConfig(), events, flows, engine)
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
            return RunResult(pipeline.packet_count, pipeline.flow_count, stopped,
                             engine.summary() if engine else None)
    finally:
        packets.close()


def run_processed_live(interface, output_path, flows_path, config: ProcessingConfig | None = None,
                       repository: RuleRepository | None = None, detections_path=None,
                       engine_limits: LimitsConfig | None = None) -> RunResult:
    extra = _detection_outputs(repository, detections_path)
    validate_interface(interface)
    validate_output_paths([], [output_path, flows_path, *extra])
    config = config or ProcessingConfig()
    with JsonlWriter(output_path) as events, JsonlWriter(flows_path) as flows, ExitStack() as stack:
        engine = _open_engine(stack, repository, detections_path, engine_limits)
        pipeline = ProcessingPipeline(config, events, flows, engine)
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
        return RunResult(pipeline.packet_count, pipeline.flow_count, stopped, engine.summary() if engine else None)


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


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="IDS packet parser and Decoder/Preprocessor/FlowTracker pipeline"
    )

    source_group = parser.add_mutually_exclusive_group(required=True)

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
    parser.add_argument("--mode", choices=("parser", "processed", "detect"), default="parser",
                        help="parser: Lab 1; processed: full Lab 2 pipeline; detect: Lab 2 pipeline + Lab 3 rule engine")
    parser.add_argument("--config", help="Optional TOML overrides for processed/detect mode")
    parser.add_argument("--flows-output", help="Flow summary JSONL in processed/detect mode (default: output/flows.jsonl)")
    parser.add_argument("--rules", action="append", default=[], metavar="FILE",
                        help="Snort rule file for detect mode; repeatable; added after the engine config's files")
    parser.add_argument("--engine-config", help="Engine TOML for detect mode, e.g. config/engine.toml (default: built-in)")
    parser.add_argument("--detections-output", help="Detection Event JSONL in detect mode (default: output/detections.jsonl)")
    parser.add_argument("--rules-report", help="Optional JSONL with every parsed rule, rule issues and a summary")

    return parser


DETECT_ONLY = ("rules", "engine_config", "detections_output", "rules_report")


def prepare_detection(args) -> tuple[RuleSet, str]:
    """Load and check the rules, report rule problems, before any output is opened."""
    ruleset = build_ruleset(load_engine_config(args.engine_config), args.rules)
    detections_path = args.detections_output or "output/detections.jsonl"
    inputs = [args.pcap, args.config, args.engine_config, *(rule_file.path for rule_file in ruleset.config.rules.files)]
    outputs = [args.output, args.flows_output or "output/flows.jsonl", detections_path]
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


def main() -> int:
    parser = build_argument_parser()
    args = parser.parse_args()

    try:
        if args.mode != "detect" and any(getattr(args, name) for name in DETECT_ONLY):
            raise ValueError("--rules, --engine-config, --detections-output and --rules-report require --mode detect")
        if args.mode in ("processed", "detect"):
            config = load_config(args.config)
            flows_path = args.flows_output or "output/flows.jsonl"
            validate_output_paths([args.pcap, args.config], [args.output, flows_path])
            ruleset, detections_path = prepare_detection(args) if args.mode == "detect" else (None, None)
            engine = {} if ruleset is None else {"repository": ruleset.repository, "detections_path": detections_path,
                                                 "engine_limits": ruleset.config.limits}
            if args.pcap is not None:
                result = run_processed_pcap(args.pcap, args.output, flows_path, config, **engine)
            else:
                result = run_processed_live(args.interface, args.output, flows_path, config, **engine)
            print(f"Processed {result.packet_count} packets, wrote {result.flow_count} flow summaries. "
                  f"Events: {args.output}. Flows: {flows_path}")
            if ruleset is not None:
                print_detection_summary(ruleset, result, detections_path)
            return 0
        if args.config is not None or args.flows_output is not None:
            raise ValueError("--config and --flows-output require --mode processed or --mode detect")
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
    except (OSError, ValueError, Scapy_Exception) as error:
        parser.error(str(error))

    print(
        f"Processed {packet_count} packets. "
        f"Output: {args.output}"
    )

    return 0
