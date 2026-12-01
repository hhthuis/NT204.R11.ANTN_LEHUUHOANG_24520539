from tests.bt4.reproduce_tc04 import run_case


def test_tc04_below_minimum_severity_is_filtered_and_not_stored():
    actual, expected = run_case()

    assert actual == expected
