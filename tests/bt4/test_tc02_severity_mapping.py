from tests.bt4.reproduce_tc02 import run_case


def test_tc02_priority_maps_to_configured_severity_and_defaults():
    actual, expected = run_case()

    assert actual == expected
