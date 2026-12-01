from tests.bt4.reproduce_tc08 import run_case


def test_tc08_event_at_window_end_creates_a_new_group():
    actual, expected = run_case()

    assert actual == expected
