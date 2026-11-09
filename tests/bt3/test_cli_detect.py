import json
import sys

import pytest

from ids import cli
from ids.engine.config import load_engine_config
from ids.engine.ruleset import RuleSetError, build_ruleset
from tests.bt3.engine_support import ROOT


TC08 = ROOT / "TEST" / "BT3" / "TC08" / "input.pcap"
TC13_RULES = ROOT / "TEST" / "BT3" / "TC13" / "input.rules"
TC03_RULES = ROOT / "TEST" / "BT3" / "TC03" / "input.rules"


def rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def run_main(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["main.py", *map(str, argv)])
    return cli.main()


def outputs(tmp_path):
    return ["--output", tmp_path / "events.jsonl", "--flows-output", tmp_path / "flows.jsonl",
            "--detections-output", tmp_path / "detections.jsonl"]


def test_detect_mode_runs_end_to_end_and_reports(tmp_path, monkeypatch, capsys):
    code = run_main(monkeypatch, "--mode", "detect", "--pcap", TC08, "--rules", TC13_RULES, "--rules", TC03_RULES,
                    *outputs(tmp_path), "--rules-report", tmp_path / "rules.jsonl")
    out, err = capsys.readouterr()

    assert code == 0
    assert len(rows(tmp_path / "events.jsonl")) == 12 and len(rows(tmp_path / "flows.jsonl")) == 3
    detections = rows(tmp_path / "detections.jsonl")
    assert len(detections) == 10  # 9 from TC13 rules + the valid admin/nocase rule of TC03
    assert "Rules: 15 loaded, 8 active, 0 invalid, 7 unsupported, 0 disabled, 0 duplicate SID" in out
    assert "Detection: 10 detections; 12 events evaluated, 0 rejected" in out
    assert err.count("warning:") == 7 and "keyword_unsupported(pcre)" in err

    report = rows(tmp_path / "rules.jsonl")
    assert [row["kind"] for row in report].count("rule") == 15
    summary = report[-1]
    assert summary["kind"] == "summary" and (summary["active"], summary["unsupported"]) == (8, 7)


def test_detect_mode_matches_lab2_outputs_of_processed_mode(tmp_path, monkeypatch, capsys):
    run_main(monkeypatch, "--mode", "processed", "--pcap", TC08, "--output", tmp_path / "p-events",
             "--flows-output", tmp_path / "p-flows")
    run_main(monkeypatch, "--mode", "detect", "--pcap", TC08, "--rules", TC13_RULES, *outputs(tmp_path))
    assert (tmp_path / "p-events").read_bytes() == (tmp_path / "events.jsonl").read_bytes()
    assert (tmp_path / "p-flows").read_bytes() == (tmp_path / "flows.jsonl").read_bytes()


def test_engine_config_files_disabled_sids_and_extra_rules_combine(tmp_path, monkeypatch, capsys):
    config = tmp_path / "engine.toml"
    config.write_text(f'[rules]\ndisabled_sids = [1013001, 4242]\n[[rules.files]]\npath = "{TC13_RULES}"\n')
    code = run_main(monkeypatch, "--mode", "detect", "--pcap", TC08, "--engine-config", config,
                    "--rules", TC03_RULES, *outputs(tmp_path))
    out, err = capsys.readouterr()

    assert code == 0
    sids = {row["sid"] for row in rows(tmp_path / "detections.jsonl")}
    assert 1013001 not in sids and {1013002, 1003001} <= sids
    assert "1 disabled" in out and "disabled_sid_unknown" in err  # 4242 matches no rule


@pytest.mark.parametrize("extra, message", [
    ([], "No enabled rule file"),
    (["--rules", "missing.rules"], "file not found"),
])
def test_unusable_rule_set_stops_before_any_output(tmp_path, monkeypatch, capsys, extra, message):
    events = tmp_path / "events.jsonl"
    events.write_text("keep")
    with pytest.raises(SystemExit) as error:
        run_main(monkeypatch, "--mode", "detect", "--pcap", TC08, *extra, *outputs(tmp_path))
    assert error.value.code == 2 and message in capsys.readouterr().err
    assert events.read_text() == "keep" and not (tmp_path / "detections.jsonl").exists()


def test_rule_limit_reached_is_an_error_not_a_partial_run(tmp_path):
    config = tmp_path / "engine.toml"
    config.write_text(f'[limits]\nmax_rules = 3\n[[rules.files]]\npath = "{TC13_RULES}"\n')
    with pytest.raises(RuleSetError, match="max_rules=3"):
        build_ruleset(load_engine_config(config))


@pytest.mark.parametrize("target", ["rules", "pcap"])
def test_detections_output_cannot_overwrite_an_input(tmp_path, monkeypatch, capsys, target):
    rules = tmp_path / "local.rules"
    rules.write_bytes(TC13_RULES.read_bytes())
    victim = rules if target == "rules" else TC08
    before = victim.read_bytes()
    with pytest.raises(SystemExit):
        run_main(monkeypatch, "--mode", "detect", "--pcap", TC08, "--rules", rules,
                 "--output", tmp_path / "e", "--flows-output", tmp_path / "f", "--detections-output", victim)
    assert victim.read_bytes() == before


@pytest.mark.parametrize("mode", ["parser", "processed"])
@pytest.mark.parametrize("flag", ["--rules", "--engine-config", "--detections-output", "--rules-report"])
def test_detect_flags_need_detect_mode(monkeypatch, capsys, mode, flag):
    with pytest.raises(SystemExit) as error:
        run_main(monkeypatch, "--mode", mode, "--pcap", TC08, flag, "x")
    assert error.value.code == 2 and "require --mode detect" in capsys.readouterr().err


LIMIT_RULES = (
    # Candidate for client → :80 packets. Packets 4 and 10 contain "e" and "t" but never "et",
    # so the search must backtrack over several "e" occurrences.
    'alert tcp any any -> any 80 (msg:"e then t"; content:"e"; content:"t",within 1; sid:7; rev:1;)\n'
    'alert tcp any any -> any 80 (msg:"admin"; content:"admin"; sid:8; rev:1;)\n'
)


def run_with_limits(tmp_path, limits: str, name: str):
    rules = tmp_path / "limits.rules"
    rules.write_text(LIMIT_RULES)
    config = tmp_path / f"{name}.toml"
    config.write_text(f'[limits]\n{limits}\n[[rules.files]]\npath = "{rules}"\n')
    ruleset = build_ruleset(load_engine_config(config))
    return cli.run_processed_pcap(TC08, tmp_path / f"{name}-e", tmp_path / f"{name}-f", repository=ruleset.repository,
                                  detections_path=tmp_path / f"{name}-d", engine_limits=ruleset.config.limits).detection


def test_default_limits_decide_every_rule(tmp_path):
    summary = run_with_limits(tmp_path, "", "default")
    assert summary.evaluation["skipped"] == 0 and summary.adapter_issues == {}
    assert summary.detections_written == 1  # rule 8 on packet 4


def test_max_search_steps_from_config_reaches_the_content_stage(tmp_path):
    summary = run_with_limits(tmp_path, "max_search_steps = 1", "steps")
    # Rule 7 on packets 4 and 10 needs a second find() → over the limit → SKIPPED, not NO_MATCH.
    assert summary.evaluation["skip_reasons"] == {"search_limit_exceeded": 2}
    assert summary.detections_written == 1  # rule 8 needs a single find and still matches packet 4


def test_max_payload_bytes_from_config_reaches_the_adapter(tmp_path):
    summary = run_with_limits(tmp_path, "max_payload_bytes = 10", "payload")
    # Payloads: packets 4 and 10 are 39 bytes, packet 5 is 40, packet 12 is 7.
    assert summary.adapter_issues == {"payload_limit_exceeded": 3}
    # Rules 7 and 8 on packets 4 and 10 have no payload buffer → SKIPPED (packet 5 is not a candidate).
    assert summary.evaluation["skip_reasons"] == {"buffer_unavailable": 4}
    assert summary.detections_written == 0
