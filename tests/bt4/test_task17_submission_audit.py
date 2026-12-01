"""Final, repository-level submission checks for Lab 4 Task 17."""

from pathlib import Path

from ids.alerts.config import StorageType, load_alert_config


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_ROOT = ROOT / "TEST" / "BT3" / "BT4"
FORMAL_CASES = tuple(f"TC{index:02d}" for index in range(1, 15))


def test_all_formal_cases_have_reproducible_evidence():
    for label in FORMAL_CASES:
        case = EVIDENCE_ROOT / label
        assert (case / "README.md").is_file(), label
        assert (case / "result.txt").is_file(), label
        assert list(case.glob("input*")), label
        assert list(case.glob("expected*")), label
        assert list(case.glob("actual*")), label
        assert "PASS" in (case / "result.txt").read_text(encoding="utf-8"), label


def test_every_formal_case_has_a_runner_and_a_pytest():
    for label in FORMAL_CASES:
        number = label.removeprefix("TC")
        assert (ROOT / "tests" / "bt4" / f"reproduce_tc{number}.py").is_file()
        assert list((ROOT / "tests" / "bt4").glob(f"test_tc{number}_*.py"))


def test_all_task_logs_and_final_audit_are_present():
    for number in range(1, 18):
        task = EVIDENCE_ROOT / f"task{number:02d}"
        assert (task / "README.md").is_file(), task.name
        assert (task / "result.txt").is_file(), task.name
    assert (EVIDENCE_ROOT / "task17" / "BT4_REQUIREMENTS_AUDIT.md").is_file()


def test_default_config_and_readme_document_the_complete_pipeline():
    config = load_alert_config(ROOT / "config" / "alerts.toml")
    assert config.storage.type is StorageType.SQLITE
    assert config.aggregation.window_seconds > 0
    assert config.report.top_n > 0

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for marker in (
        "--mode alert",
        "--mode report",
        "config/alerts.toml",
        "TC01–TC14 (14/14)",
        "Khai báo sử dụng công cụ AI — Bài 4",
    ):
        assert marker in readme
