"""Validated, immutable configuration for the Lab 4 Alert and Report modules.

``load_alert_config()`` uses built-in defaults when no path is supplied. A TOML
file may override individual settings. Relative storage paths resolve against
the configuration file, so they do not depend on the working directory.
"""

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from ids.alerts.models import AlertSeverity
from ids.config import ConfigError, _policy, _positive_integer


class StorageType(StrEnum):
    SQLITE = "sqlite"


def _severity(name: str, value: Any) -> AlertSeverity:
    return _policy(name, value, AlertSeverity)


def _default_mapping() -> dict[int, AlertSeverity]:
    return {
        1: AlertSeverity.CRITICAL,
        2: AlertSeverity.HIGH,
        3: AlertSeverity.MEDIUM,
        4: AlertSeverity.LOW,
    }


@dataclass(frozen=True, slots=True)
class SeverityConfig:
    mapping: Mapping[int, AlertSeverity] = field(default_factory=_default_mapping)
    default_severity: AlertSeverity = AlertSeverity.LOW
    minimum_severity: AlertSeverity = AlertSeverity.LOW

    def __post_init__(self) -> None:
        if not isinstance(self.mapping, Mapping):
            raise ConfigError("severity.mapping must be a TOML table")
        normalized: dict[int, AlertSeverity] = {}
        for priority, severity in self.mapping.items():
            _positive_integer("severity.mapping priority", priority)
            normalized[priority] = _severity(
                f"severity.mapping.{priority}", severity
            )
        object.__setattr__(self, "mapping", MappingProxyType(normalized))
        object.__setattr__(
            self,
            "default_severity",
            _severity("severity.default_severity", self.default_severity),
        )
        object.__setattr__(
            self,
            "minimum_severity",
            _severity("severity.minimum_severity", self.minimum_severity),
        )


@dataclass(frozen=True, slots=True)
class FilteringConfig:
    suppressed_sids: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.suppressed_sids, (tuple, list, set, frozenset)):
            raise ConfigError(
                "filtering.suppressed_sids must be a list of positive integers"
            )
        for sid in self.suppressed_sids:
            _positive_integer("filtering.suppressed_sids item", sid)
        object.__setattr__(self, "suppressed_sids", frozenset(self.suppressed_sids))


@dataclass(frozen=True, slots=True)
class AggregationConfig:
    enabled: bool = True
    window_seconds: int = 60

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ConfigError("aggregation.enabled must be true or false")
        _positive_integer("aggregation.window_seconds", self.window_seconds)


@dataclass(frozen=True, slots=True)
class StorageConfig:
    type: StorageType = StorageType.SQLITE
    path: Path = Path("output/alerts.db")

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "type", _policy("storage.type", self.type, StorageType)
        )
        if not isinstance(self.path, (str, Path)) or not str(self.path).strip():
            raise ConfigError("storage.path must be non-empty text")
        object.__setattr__(self, "path", Path(self.path))


@dataclass(frozen=True, slots=True)
class ReportConfig:
    top_n: int = 10

    def __post_init__(self) -> None:
        _positive_integer("report.top_n", self.top_n)


@dataclass(frozen=True, slots=True)
class AlertConfig:
    severity: SeverityConfig = field(default_factory=SeverityConfig)
    filtering: FilteringConfig = field(default_factory=FilteringConfig)
    aggregation: AggregationConfig = field(default_factory=AggregationConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    report: ReportConfig = field(default_factory=ReportConfig)

    def __post_init__(self) -> None:
        sections = (
            ("severity", SeverityConfig),
            ("filtering", FilteringConfig),
            ("aggregation", AggregationConfig),
            ("storage", StorageConfig),
            ("report", ReportConfig),
        )
        for name, model in sections:
            if not isinstance(getattr(self, name), model):
                raise ConfigError(f"{name} must be a {model.__name__} instance")


def _table(data: Any, name: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigError(f"{name} must be a TOML table")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"Unknown setting in {name}: {', '.join(unknown)}")
    return data


def _mapping(data: Any) -> dict[int, Any]:
    if not isinstance(data, dict):
        raise ConfigError("severity.mapping must be a TOML table")
    result: dict[int, Any] = {}
    for raw_priority, severity in data.items():
        if not isinstance(raw_priority, str) or not raw_priority.isdecimal():
            raise ConfigError(
                "severity.mapping keys must be positive integer priorities"
            )
        priority = int(raw_priority)
        _positive_integer("severity.mapping priority", priority)
        if priority in result:
            raise ConfigError(f"severity.mapping has duplicate priority {priority}")
        result[priority] = severity
    return result


def load_alert_config(path: str | Path | None = None) -> AlertConfig:
    """Load partial TOML overrides, rejecting bad values and silent typos."""
    if path is None:
        return AlertConfig()

    config_path = Path(path)
    try:
        with config_path.open("rb") as source:
            data = tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError, UnicodeError) as error:
        raise ConfigError(
            f"Cannot load alert configuration '{config_path}': {error}"
        ) from error

    _table(
        data,
        "alert configuration",
        {"severity", "filtering", "aggregation", "storage", "report"},
    )
    severity = _table(
        data.get("severity", {}),
        "severity",
        {"mapping", "default_severity", "minimum_severity"},
    )
    filtering = _table(
        data.get("filtering", {}), "filtering", {"suppressed_sids"}
    )
    aggregation = _table(
        data.get("aggregation", {}), "aggregation", {"enabled", "window_seconds"}
    )
    storage = _table(data.get("storage", {}), "storage", {"type", "path"})
    report = _table(data.get("report", {}), "report", {"top_n"})

    storage_settings = dict(storage)
    if "path" in storage_settings:
        raw_path = storage_settings["path"]
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ConfigError("storage.path must be non-empty text")
        storage_path = Path(raw_path)
        if not storage_path.is_absolute():
            storage_path = Path(
                os.path.normpath(config_path.resolve().parent / storage_path)
            )
        storage_settings["path"] = storage_path

    severity_settings = dict(severity)
    if "mapping" in severity_settings:
        severity_settings["mapping"] = _mapping(severity_settings["mapping"])

    return AlertConfig(
        severity=SeverityConfig(**severity_settings),
        filtering=FilteringConfig(**filtering),
        aggregation=AggregationConfig(**aggregation),
        storage=StorageConfig(**storage_settings),
        report=ReportConfig(**report),
    )
