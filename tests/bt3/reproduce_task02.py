"""Read existing PCAPs through Lab 2, then export real Adapter results.

This replay harness uses the packet parser; production Adapter does not.
No Core Engine rule matching or Detection Event generation is executed.
"""

import argparse
import hashlib
import json
from pathlib import Path

from ids.capture.pcap import read_pcap
from ids.config import load_config
from ids.decoders.decoder import decode_event
from ids.engine.adapter import adapt_event
from ids.flows.tracker import FlowTracker
from ids.models import CaptureSource
from ids.pipeline import parse_packet
from ids.preprocessors.preprocessor import preprocess_event


ROOT = Path(__file__).resolve().parents[2]
CASES = {
    "http-url": "TEST/lab02/T01/input.pcap",
    "tcp-handshake": "TEST/lab02/T07/input.pcap",
    "tcp-fin": "TEST/lab02/T09/fin/input.pcap",
    "tcp-rst": "TEST/lab02/T09/rst/input.pcap",
    "dns-udp": "TEST/lab02/T10/input.pcap",
    "http-response-first": "TEST/http-response.pcap",
    "smtp-response-first": "TEST/smtp-response.pcap",
}


def replay_case(name):
    path = ROOT / CASES[name]
    config_path = path.parent / "config.toml"
    config = load_config(config_path if config_path.exists() else ROOT / "config/default.toml")
    tracker = FlowTracker(config.tracker)
    rows = []
    for index, packet in enumerate(read_pcap(path), 1):
        parsed = parse_packet(packet, index, CaptureSource("pcap", path.name))
        event = preprocess_event(decode_event(parsed, config.decoder), config.preprocessor)
        saved = tracker.track(event)
        before = saved.to_dict()
        adapted = adapt_event(saved, tracker)
        assert saved.to_dict() == before, "Adapter mutated the Lab 2 event"
        assert adapted.engine_input is not None, adapted.issues
        if saved.flow is not None:
            context = adapted.engine_input.flow
            assert context is not None and context.record.flow_id == saved.flow.flow_id
        rows.append(adapted.to_dict())
    tracker.finish()
    assert not tracker._roles and not tracker._last_observations
    return rows


def reproduce(directory):
    directory.mkdir(parents=True, exist_ok=True)
    report = []
    for name, relative_path in CASES.items():
        rows = replay_case(name)
        filename = f"{name}.json"
        (directory / filename).write_text(json.dumps(rows, ensure_ascii=False, allow_nan=False, indent=2) + "\n", encoding="utf-8")
        entry = {"case": name, "input": relative_path,
                 "input_sha256": hashlib.sha256((ROOT / relative_path).read_bytes()).hexdigest(),
                 "output": filename, "events": len(rows),
                 "contexts": sum(row["engine_input"]["flow"] is not None for row in rows),
                 "status": "PASS"}
        report.append(entry)
        print(f"{name}: PASS; events={entry['events']}; flow contexts={entry['contexts']}")
    (directory / "cases.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Task 02 replay PASS; Adapter only, no rule matching or detections")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "TEST/BT3/task02")
    reproduce(parser.parse_args().output_dir)


if __name__ == "__main__":
    main()
