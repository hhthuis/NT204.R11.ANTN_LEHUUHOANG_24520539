from tests.bt4.reproduce_tc10 import run_case


def test_tc10_time_and_optional_filters_are_combined():
    actual, expected = run_case()

    assert actual == expected
