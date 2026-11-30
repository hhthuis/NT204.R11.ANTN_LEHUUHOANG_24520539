from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from ids.alerts.config import (
    AggregationConfig,
    AlertConfig,
    FilteringConfig,
    ReportConfig,
    SeverityConfig,
    StorageConfig,
    StorageType,
    load_alert_config,
)
from ids.alerts.models import AlertSeverity
from ids.config import ConfigError


ROOT = Path(__file__).resolve().parents[2]


def write_config(tmp_path, content: str) -> Path:
    path = tmp_path / "alerts.toml"
    path.write_text(content, encoding="utf-8")
    return path


def test_project_config_loads_all_policies_and_resolves_storage_path():
    config = load_alert_config(ROOT / "config" / "alerts.toml")

    assert dict(config.severity.mapping) == {
        1: AlertSeverity.CRITICAL,
        2: AlertSeverity.HIGH,
        3: AlertSeverity.MEDIUM,
        4: AlertSeverity.LOW,
    }
    assert config.severity.default_severity is AlertSeverity.LOW
    assert config.severity.minimum_severity is AlertSeverity.LOW
    assert config.filtering.suppressed_sids == frozenset()
    assert config.aggregation == AggregationConfig(enabled=True, window_seconds=60)
    assert config.storage == StorageConfig(
        StorageType.SQLITE, ROOT / "output" / "alerts.db"
    )
    assert config.report == ReportConfig(top_n=10)


def test_partial_overrides_keep_defaults_and_models_are_immutable(tmp_path):
    path = write_config(
        tmp_path,
        '''
[severity]
default_severity = "MEDIUM"
minimum_severity = "HIGH"
[severity.mapping]
1 = "CRITICAL"
7 = "HIGH"
[filtering]
suppressed_sids = [100002, 100001, 100002]
[aggregation]
enabled = false
window_seconds = 300
[storage]
path = "data/alerts.sqlite3"
[report]
top_n = 5
''',
    )
    config = load_alert_config(path)

    assert dict(config.severity.mapping) == {
        1: AlertSeverity.CRITICAL,
        7: AlertSeverity.HIGH,
    }
    assert config.severity.default_severity is AlertSeverity.MEDIUM
    assert config.severity.minimum_severity is AlertSeverity.HIGH
    assert config.filtering.suppressed_sids == {100001, 100002}
    assert config.aggregation == AggregationConfig(False, 300)
    assert config.storage.path == tmp_path / "data" / "alerts.sqlite3"
    assert config.storage.type is StorageType.SQLITE
    assert config.report.top_n == 5
    with pytest.raises(FrozenInstanceError):
        config.report.top_n = 20
    with pytest.raises(TypeError):
        config.severity.mapping[1] = AlertSeverity.LOW


def test_relative_storage_path_is_stable_after_working_directory_changes(
    tmp_path, monkeypatch
):
    config_path = write_config(tmp_path, '[storage]\npath = "db/alerts.db"\n')
    monkeypatch.chdir(ROOT)
    config = load_alert_config(config_path)
    monkeypatch.chdir(ROOT / "tests")

    assert config.storage.path == tmp_path / "db" / "alerts.db"
    assert config.storage.path.is_absolute()


def test_empty_file_uses_builtin_defaults(tmp_path):
    assert load_alert_config(write_config(tmp_path, "")) == AlertConfig()
    assert load_alert_config() == AlertConfig()


@pytest.mark.parametrize(
    "content, message",
    [
        ('[severity]\ndefault_severity = "URGENT"\n', "severity.default_severity"),
        ('[severity]\nminimum_severity = 1\n', "severity.minimum_severity"),
        ('[severity]\nmapping = []\n', "severity.mapping must be a TOML table"),
        ('[severity.mapping]\nzero = "LOW"\n', "keys must be positive integer"),
        ('[severity.mapping]\n0 = "LOW"\n', "positive integer"),
        ('[severity.mapping]\n1 = "URGENT"\n', "severity.mapping.1"),
        ('[severity.mapping]\n01 = "LOW"\n1 = "HIGH"\n', "duplicate priority 1"),
    ],
)
def test_invalid_severity_configuration_is_rejected(tmp_path, content, message):
    with pytest.raises(ConfigError, match=message):
        load_alert_config(write_config(tmp_path, content))


@pytest.mark.parametrize(
    "content, message",
    [
        ("[filtering]\nsuppressed_sids = 1\n", "list of positive integers"),
        ("[filtering]\nsuppressed_sids = [0]\n", "positive integer"),
        ("[filtering]\nsuppressed_sids = [true]\n", "positive integer"),
        ("[aggregation]\nenabled = 1\n", "true or false"),
        ("[aggregation]\nwindow_seconds = 0\n", "positive integer"),
        ("[aggregation]\nwindow_seconds = true\n", "positive integer"),
        ('[storage]\ntype = "jsonl"\n', "storage.type must be one of: sqlite"),
        ('[storage]\npath = ""\n', "storage.path must be non-empty text"),
        ("[storage]\npath = 1\n", "storage.path must be non-empty text"),
        ("[report]\ntop_n = 0\n", "positive integer"),
        ("[report]\ntop_n = true\n", "positive integer"),
    ],
)
def test_invalid_filter_aggregation_storage_and_report_values_are_rejected(
    tmp_path, content, message
):
    with pytest.raises(ConfigError, match=message):
        load_alert_config(write_config(tmp_path, content))


@pytest.mark.parametrize(
    "content, message",
    [
        ("[alerts]\n", "Unknown setting in alert configuration: alerts"),
        ("[severity]\ndefault = 'LOW'\n", "Unknown setting in severity: default"),
        ("[filtering]\nsids = []\n", "Unknown setting in filtering: sids"),
        ("[aggregation]\nwindow = 60\n", "Unknown setting in aggregation: window"),
        ("[storage]\nbackend = 'sqlite'\n", "Unknown setting in storage: backend"),
        ("[report]\ntop = 10\n", "Unknown setting in report: top"),
        ("severity = 1\n", "severity must be a TOML table"),
    ],
)
def test_unknown_or_wrongly_typed_settings_are_rejected(tmp_path, content, message):
    with pytest.raises(ConfigError, match=message):
        load_alert_config(write_config(tmp_path, content))


def test_unreadable_or_malformed_toml_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="Cannot load alert configuration"):
        load_alert_config(tmp_path / "missing.toml")
    with pytest.raises(ConfigError, match="Cannot load alert configuration"):
        load_alert_config(write_config(tmp_path, "[severity\n"))


@pytest.mark.parametrize(
    "constructor, settings",
    [
        (SeverityConfig, {"mapping": {True: "LOW"}}),
        (SeverityConfig, {"default_severity": "URGENT"}),
        (FilteringConfig, {"suppressed_sids": ["1"]}),
        (AggregationConfig, {"enabled": "yes"}),
        (AggregationConfig, {"window_seconds": -1}),
        (StorageConfig, {"type": "jsonl"}),
        (StorageConfig, {"path": ""}),
        (ReportConfig, {"top_n": 0}),
    ],
)
def test_direct_config_construction_is_validated(constructor, settings):
    with pytest.raises(ConfigError):
        constructor(**settings)


@pytest.mark.parametrize(
    "section", ["severity", "filtering", "aggregation", "storage", "report"]
)
def test_alert_config_requires_validated_section_models(section):
    with pytest.raises(ConfigError, match=f"{section} must be a"):
        AlertConfig(**{section: {}})
