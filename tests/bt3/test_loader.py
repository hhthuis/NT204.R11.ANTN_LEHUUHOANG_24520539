import os
from pathlib import Path

import pytest

from ids.engine.config import LimitsConfig, RuleFile, load_engine_config
from ids.engine.loader import LoadIssue, RuleText, load_rules


ROOT = Path(__file__).resolve().parents[2]
RULE = 'alert tcp any any -> any 80 (msg:"x"; sid:{}; rev:1;)'


def write(tmp_path, name, content: str | bytes) -> RuleFile:
    path = tmp_path / name
    path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    return RuleFile(path)


def located(report):
    return [(Path(rule.source_file).name, rule.source_line, rule.text) for rule in report.rules]


def codes(report):
    return [(issue.code, Path(issue.source_file).name if issue.source_file else None, issue.source_line) for issue in report.issues]


def test_blank_and_whole_line_comments_are_dropped_but_rule_text_is_untouched(tmp_path):
    rules = write(tmp_path, "a.rules", "\n".join([
        "# header comment",
        "",
        "   ",
        "    # indented comment",
        "# " + RULE.format(1),
        RULE.format(2),
        '  alert tcp any any -> any any (msg:"hash # inside"; content:"#"; sid:3; rev:1;)  ',
        "include other.rules",
        "\t",
    ]) + "\n")

    report = load_rules([rules])

    assert located(report) == [
        ("a.rules", 6, RULE.format(2)),
        ("a.rules", 7, 'alert tcp any any -> any any (msg:"hash # inside"; content:"#"; sid:3; rev:1;)'),
        ("a.rules", 8, "include other.rules"),  # Parser reports unsupported later.
    ]
    assert (report.comment_lines, report.blank_lines) == (3, 3)
    assert report.issues == () and not report.truncated
    assert report.files_loaded == (str(rules.path),)


def test_continuation_joins_lines_and_keeps_the_first_line_number(tmp_path):
    rules = write(tmp_path, "a.rules", "\n".join([
        "alert tcp any any -> any 80 ( \\",
        '    msg:"split"; \\',
        "    sid:1; rev:1;)",
        RULE.format(2),
    ]))

    assert located(load_rules([rules])) == [
        ("a.rules", 1, 'alert tcp any any -> any 80 ( msg:"split"; sid:1; rev:1;)'),
        ("a.rules", 4, RULE.format(2)),
    ]


def test_commented_line_ending_in_backslash_never_absorbs_the_next_rule(tmp_path):
    rules = write(tmp_path, "a.rules", "# alert tcp any any -> any 80 ( \\\n" + RULE.format(1) + "\n")

    report = load_rules([rules])

    assert located(report) == [("a.rules", 2, RULE.format(1))]
    assert report.issues == ()


@pytest.mark.parametrize("breaker, code_line", [("", 1), ("# note", 1)])
def test_continuation_broken_by_blank_or_comment_is_reported(tmp_path, breaker, code_line):
    rules = write(tmp_path, "a.rules", "\n".join(["alert tcp any any -> any 80 ( \\", breaker, RULE.format(2)]))

    report = load_rules([rules])

    assert codes(report) == [("unterminated_continuation", "a.rules", code_line)]
    assert located(report) == [("a.rules", 3, RULE.format(2))]


def test_continuation_at_end_of_file_is_reported(tmp_path):
    rules = write(tmp_path, "a.rules", RULE.format(1) + "\n\n  alert tcp any any -> any 80 ( \\\n")

    report = load_rules([rules])

    assert codes(report) == [("unterminated_continuation", "a.rules", 3)]
    assert [rule.source_line for rule in report.rules] == [1]


def test_bad_utf8_line_is_skipped_and_following_lines_still_load(tmp_path):
    rules = write(tmp_path, "a.rules", b"\xef\xbb\xbf" + RULE.format(1).encode() + b"\r\n"
                  + b'alert tcp any any -> any 80 (msg:"\xff"; sid:2; rev:1;)\r\n'
                  + RULE.format(3).encode() + b"\r\n")

    report = load_rules([rules])

    assert located(report) == [("a.rules", 1, RULE.format(1)), ("a.rules", 3, RULE.format(3))]
    assert codes(report) == [("line_decode_error", "a.rules", 2)]


def test_bad_utf8_inside_continuation_drops_only_that_rule(tmp_path):
    rules = write(tmp_path, "a.rules", b"alert tcp any any -> any 80 ( \\\n\xff\n" + RULE.format(3).encode())

    report = load_rules([rules])

    assert codes(report) == [("unterminated_continuation", "a.rules", 1), ("line_decode_error", "a.rules", 2)]
    assert located(report) == [("a.rules", 3, RULE.format(3))]


def test_files_keep_order_and_failures_do_not_stop_other_files(tmp_path):
    first = write(tmp_path, "first.rules", RULE.format(1))
    off = write(tmp_path, "off.rules", RULE.format(9))
    off = RuleFile(off.path, enabled=False)
    missing = RuleFile(tmp_path / "missing.rules")
    folder = RuleFile(tmp_path)
    last = write(tmp_path, "last.rules", RULE.format(2))

    report = load_rules([first, off, missing, folder, last])

    assert [rule.text for rule in report.rules] == [RULE.format(1), RULE.format(2)]
    assert report.files_loaded == (str(first.path), str(last.path))
    assert report.files_disabled == (str(off.path),)
    assert report.files_failed == (str(missing.path), str(tmp_path))
    assert [(issue.code, issue.message) for issue in report.issues] == [
        ("file_unreadable", "Cannot read rule file: file not found"),
        ("file_unreadable", "Cannot read rule file: not a regular file"),
    ]


def test_duplicate_enabled_entries_load_once_but_disabled_entry_does_not_block(tmp_path):
    rules = write(tmp_path, "a.rules", RULE.format(1))
    alias = RuleFile(tmp_path / "sub" / ".." / "a.rules")
    (tmp_path / "sub").mkdir()

    report = load_rules([RuleFile(rules.path, enabled=False), rules, alias])

    assert [rule.text for rule in report.rules] == [RULE.format(1)]
    assert codes(report) == [("duplicate_file", "a.rules", None)]


def test_symlinked_duplicate_is_detected(tmp_path):
    rules = write(tmp_path, "a.rules", RULE.format(1))
    link = tmp_path / "link.rules"
    os.symlink(rules.path, link)

    report = load_rules([rules, RuleFile(link)])

    assert len(report.rules) == 1 and report.issues[0].code == "duplicate_file"


def test_oversized_file_is_skipped_not_truncated(tmp_path):
    small = write(tmp_path, "small.rules", RULE.format(1))
    big = write(tmp_path, "big.rules", RULE.format(2) + "\n" + RULE.format(3))
    limit = len(RULE.format(2)) + 1

    report = load_rules([big, small], LimitsConfig(max_file_bytes=limit))

    assert [rule.text for rule in report.rules] == [RULE.format(1)]
    assert codes(report) == [("file_too_large", "big.rules", None)]
    assert report.files_failed == (str(big.path),)


def test_file_exactly_at_limit_loads(tmp_path):
    rules = write(tmp_path, "a.rules", RULE.format(1))

    report = load_rules([rules], LimitsConfig(max_file_bytes=len(RULE.format(1))))

    assert len(report.rules) == 1 and report.issues == ()


def test_overlong_rule_is_skipped_with_its_start_line(tmp_path):
    long_rule = "alert tcp any any -> any 80 ( \\\n" + 'msg:"' + "A" * 100 + '"; sid:1; rev:1;)'
    rules = write(tmp_path, "a.rules", long_rule + "\n" + RULE.format(2))

    report = load_rules([rules], LimitsConfig(max_rule_bytes=len(RULE.format(2))))

    assert located(report) == [("a.rules", 3, RULE.format(2))]
    assert codes(report) == [("rule_too_long", "a.rules", 1)]


def test_rule_limit_marks_partial_load_and_stops(tmp_path):
    first = write(tmp_path, "a.rules", "\n".join(RULE.format(sid) for sid in (1, 2, 3)))
    second = write(tmp_path, "b.rules", RULE.format(4))

    report = load_rules([first, second], LimitsConfig(max_rules=2))

    assert [rule.source_line for rule in report.rules] == [1, 2]
    assert codes(report) == [("rule_limit_reached", "a.rules", 3)]
    assert report.truncated
    assert report.files_loaded == (str(first.path),)


def test_empty_inputs_give_an_empty_successful_report(tmp_path):
    report = load_rules([write(tmp_path, "empty.rules", b"")])
    assert report.rules == () and report.issues == () and not report.truncated
    assert load_rules([]).files_loaded == ()


def test_default_config_loads_the_project_rule_file():
    config = load_engine_config(ROOT / "config" / "engine.toml")

    report = load_rules(config.rules.files, config.limits)

    assert report.files_loaded == (str(ROOT / "rules" / "local.rules"),)
    assert report.issues == ()


def test_report_exports_json_with_source_locations(tmp_path):
    rules = write(tmp_path, "a.rules", RULE.format(1) + "\n")
    data = load_rules([rules]).to_dict()

    assert data["rules"] == [RuleText(RULE.format(1), str(rules.path), 1).to_dict()]
    assert set(data) == {"rules", "issues", "files_loaded", "files_disabled", "files_failed",
                         "comment_lines", "blank_lines", "truncated"}
    assert LoadIssue("x", "y").to_dict() == {"code": "x", "message": "y", "source_file": None, "source_line": None}
