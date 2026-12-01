from tests.bt4.reproduce_tc06 import run_case


def test_tc06_distinct_events_create_independent_groups():
    actual, expected = run_case()

    assert actual == expected
