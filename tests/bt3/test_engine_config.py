from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from ids.config import ConfigError
from ids.engine.config import EngineConfig, LimitsConfig, RuleFile, RulesConfig, load_engine_config


ROOT = Path(__file__).resolve().parents[2]


def write_config(tmp_path, content: str) -> Path:
    path = tmp_path / "engine.toml"
    path.write_text(content, encoding="utf-8")
    return path


def test_default_file_lists_local_rules_and_keeps_builtin_limits():
    config = load_engine_config(ROOT / "config" / "engine.toml")

    assert config.rules.files == (RuleFile(ROOT / "rules" / "local.rules"),)
    assert config.rules.disabled_sids == frozenset()
    assert config.limits == LimitsConfig() == load_engine_config().limits
    assert load_engine_config() == EngineConfig()


def test_relative_paths_follow_the_config_file_and_keep_order(tmp_path, monkeypatch):
    path = write_config(tmp_path, '''
[rules]
disabled_sids = [1000002, 1000001]
[[rules.files]]
path = "b.rules"
[[rules.files]]
path = "sub/../a.rules"
enabled = false
[[rules.files]]
path = "/abs/c.rules"
[limits]
max_rules = 5
''')
    monkeypatch.chdir(ROOT)
    config = load_engine_config(path)

    assert config.rules.files == (
        RuleFile(tmp_path / "b.rules"), RuleFile(tmp_path / "a.rules", False), RuleFile(Path("/abs/c.rules")),
    )
    assert config.rules.disabled_sids == {1000001, 1000002}
    assert config.limits.max_rules == 5
    assert config.limits.max_file_bytes == LimitsConfig().max_file_bytes
    with pytest.raises(FrozenInstanceError):
        config.limits.max_rules = 0


def test_relative_config_path_gives_absolute_rule_paths_that_survive_chdir(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    config = load_engine_config(Path("config") / "engine.toml")
    monkeypatch.chdir(tmp_path)

    assert config.rules.files[0].path == ROOT / "rules" / "local.rules"
    assert config.rules.files[0].path.is_file()


def test_empty_config_uses_defaults_and_no_files_is_allowed(tmp_path):
    assert load_engine_config(write_config(tmp_path, "")) == EngineConfig()
    assert EngineConfig().rules.files == ()


@pytest.mark.parametrize("content, message", [
    ("[engine]\n", "Unknown setting in engine configuration: engine"),
    ("[rules]\nfile = []\n", "Unknown setting in rules: file"),
    ("[limits]\nmax_rule = 1\n", "Unknown setting in limits: max_rule"),
    ("[[rules.files]]\npath = 'a'\nenable = false\n", "Unknown setting in rules.files: enable"),
    ("[[rules.files]]\nenabled = true\n", "requires path"),
    ("[[rules.files]]\npath = ''\n", "non-empty"),
    ("[[rules.files]]\npath = 1\n", "non-empty"),
    ("[[rules.files]]\npath = 'a'\nenabled = 'no'\n", "true or false"),
    ("[rules]\nfiles = 'a.rules'\n", "array of tables"),
    ("[rules]\nfiles = ['a.rules']\n", "TOML table"),
    ("[rules]\ndisabled_sids = [0]\n", "positive integer"),
    ("[rules]\ndisabled_sids = [true]\n", "positive integer"),
    ("[rules]\ndisabled_sids = ['1']\n", "positive integer"),
    ("[rules]\ndisabled_sids = 1\n", "list of positive integers"),
    ("[limits]\nmax_rules = 0\n", "positive integer"),
    ("[limits]\nmax_file_bytes = true\n", "positive integer"),
    ("[limits]\nmax_rule_bytes = 1.5\n", "positive integer"),
    ("rules = 1\n", "TOML table"),
])
def test_bad_settings_are_rejected(tmp_path, content, message):
    with pytest.raises(ConfigError, match=message):
        load_engine_config(write_config(tmp_path, content))


def test_unreadable_or_bad_toml_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="Cannot load engine configuration"):
        load_engine_config(tmp_path / "missing.toml")
    with pytest.raises(ConfigError, match="Cannot load engine configuration"):
        load_engine_config(write_config(tmp_path, "[rules\n"))


def test_models_validate_direct_construction():
    with pytest.raises(ConfigError):
        RulesConfig(files=("a.rules",))
    with pytest.raises(ConfigError):
        EngineConfig(rules={})
    assert RulesConfig(files=[RuleFile("a.rules")]).files == (RuleFile(Path("a.rules")),)
