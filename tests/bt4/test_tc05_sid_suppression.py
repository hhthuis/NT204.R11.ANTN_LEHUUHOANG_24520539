from tests.bt4.reproduce_tc05 import run_case


def test_tc05_suppressed_sid_is_filtered_and_not_stored():
    actual, expected = run_case()

    assert actual == expected
