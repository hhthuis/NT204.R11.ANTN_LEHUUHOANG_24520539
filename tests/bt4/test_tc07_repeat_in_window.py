from tests.bt4.reproduce_tc07 import run_case


def test_tc07_repeated_events_in_window_increment_one_group():
    actual, expected = run_case()

    assert actual == expected
