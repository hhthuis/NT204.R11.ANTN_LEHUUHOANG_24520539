"""Validated, immutable configuration for the Lab 3 Core Engine.

load_engine_config() uses built-in defaults. A TOML file may override
individual settings. Relative rule paths resolve against the directory of the
config file, so loading does not depend on the working directory.
"""

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from ids.config import ConfigError, _positive_integer


@dataclass(frozen=True, slots=True)
class RuleFile:
    path: Path
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.path, (str, Path)) or not str(self.path).strip():
            raise ConfigError("rules.files path must be non-empty text")
        object.__setattr__(self, "path", Path(self.path))
        if type(self.enabled) is not bool:
            raise ConfigError("rules.files enabled must be true or false")


@dataclass(frozen=True, slots=True)
class RulesConfig:
    """File order is kept: later duplicate-SID handling depends on it.

    disabled_sids is applied by the repository after parsing; disabled rules are
    still parsed and reported, only never activated.
    """
    files: tuple[RuleFile, ...] = ()
    disabled_sids: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.files, (tuple, list)) or any(not isinstance(item, RuleFile) for item in self.files):
            raise ConfigError("rules.files must be a list of rule file entries")
        object.__setattr__(self, "files", tuple(self.files))
        if not isinstance(self.disabled_sids, (tuple, list, set, frozenset)):
            raise ConfigError("rules.disabled_sids must be a list of positive integers")
        for sid in self.disabled_sids:
            _positive_integer("rules.disabled_sids item", sid)
        object.__setattr__(self, "disabled_sids", frozenset(self.disabled_sids))


@dataclass(frozen=True, slots=True)
class LimitsConfig:
    """Engine limits; oversized input is skipped and reported, never truncated."""
    max_file_bytes: int = 1_048_576
    max_rules: int = 10_000
    max_rule_bytes: int = 8_192  # One logical rule after joining continuation lines.
    max_content_bytes: int = 1_024  # One decoded content pattern.
    max_payload_bytes: int = 1_048_576  # Adapter: larger payloads get no buffer (content → SKIPPED).
    max_search_steps: int = 10_000  # Content search per rule evaluation; exceeded → SKIPPED.

    def __post_init__(self) -> None:
        for item in fields(self):
            _positive_integer(f"limits.{item.name}", getattr(self, item.name))


@dataclass(frozen=True, slots=True)
class EngineConfig:
    rules: RulesConfig = field(default_factory=RulesConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)

    def __post_init__(self) -> None:
        for name, model in (("rules", RulesConfig), ("limits", LimitsConfig)):
            if not isinstance(getattr(self, name), model):
                raise ConfigError(f"{name} must be a {model.__name__} instance")


def _table(data: Any, name: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigError(f"{name} must be a TOML table")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"Unknown setting in {name}: {', '.join(unknown)}")
    return data


def _rule_files(entries: Any, base: Path) -> tuple[RuleFile, ...]:
    if not isinstance(entries, list):
        raise ConfigError("rules.files must be an array of tables")
    result = []
    for entry in entries:
        entry = _table(entry, "rules.files", {"path", "enabled"})
        if "path" not in entry:
            raise ConfigError("rules.files entry requires path")
        rule_file = RuleFile(**entry)
        if not rule_file.path.is_absolute():
            rule_file = RuleFile(Path(os.path.normpath(base / rule_file.path)), rule_file.enabled)
        result.append(rule_file)
    return tuple(result)


def load_engine_config(path: str | Path | None = None) -> EngineConfig:
    """Load partial overrides, rejecting bad settings and silent typos."""
    if path is None:
        return EngineConfig()

    config_path = Path(path)
    try:
        with config_path.open("rb") as source:
            data = tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError, UnicodeError) as error:
        raise ConfigError(f"Cannot load engine configuration '{config_path}': {error}") from error

    _table(data, "engine configuration", {"rules", "limits"})
    rules = _table(data.get("rules", {}), "rules", {"files", "disabled_sids"})
    limits = _table(data.get("limits", {}), "limits", {item.name for item in fields(LimitsConfig)})
    return EngineConfig(
        rules=RulesConfig(
            # Absolute base: a relative --config path must not leave rule paths CWD-relative.
            files=_rule_files(rules.get("files", []), config_path.resolve().parent),
            disabled_sids=rules.get("disabled_sids", frozenset()),
        ),
        limits=LimitsConfig(**limits),
    )
