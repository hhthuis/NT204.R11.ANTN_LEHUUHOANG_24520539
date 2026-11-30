import pytest

from ids.alerts.config import SeverityConfig
from ids.alerts.models import AlertSeverity
from ids.alerts.severity import (
    SeverityDecisionSource,
    map_priority_to_severity,
)


def test_configured_mapping_controls_each_priority_result():
    config = SeverityConfig(
        mapping={1: "HIGH", 2: "LOW", 7: "CRITICAL"},
        default_severity="MEDIUM",
    )

    assert map_priority_to_severity(1, config).severity is AlertSeverity.HIGH
    assert map_priority_to_severity(2, config).severity is AlertSeverity.LOW
    decision = map_priority_to_severity(7, config)
    assert decision.severity is AlertSeverity.CRITICAL
    assert decision.source is SeverityDecisionSource.MAPPING


def test_missing_priority_uses_configured_default_with_explicit_source():
    decision = map_priority_to_severity(
        None, SeverityConfig(default_severity="HIGH")
    )

    assert decision.priority is None
    assert decision.severity is AlertSeverity.HIGH
    assert decision.source is SeverityDecisionSource.DEFAULT_MISSING_PRIORITY


def test_unmapped_priority_uses_configured_default_with_explicit_source():
    decision = map_priority_to_severity(
        99,
        SeverityConfig(mapping={1: "CRITICAL"}, default_severity="MEDIUM"),
    )

    assert decision.priority == 99
    assert decision.severity is AlertSeverity.MEDIUM
    assert decision.source is SeverityDecisionSource.DEFAULT_UNMAPPED_PRIORITY


@pytest.mark.parametrize("priority", [0, -1, True, "1", 1.5])
def test_invalid_unvalidated_priority_is_not_silently_treated_as_default(priority):
    with pytest.raises(ValueError, match="positive integer or null"):
        map_priority_to_severity(priority, SeverityConfig())


def test_wrong_config_type_is_rejected_at_the_module_boundary():
    with pytest.raises(TypeError, match="SeverityConfig"):
        map_priority_to_severity(1, {})


def test_decision_exports_auditable_json_values():
    saved = map_priority_to_severity(1, SeverityConfig()).to_dict()

    assert saved == {
        "priority": 1,
        "severity": "CRITICAL",
        "source": "mapping",
    }
