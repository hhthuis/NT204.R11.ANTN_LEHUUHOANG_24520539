from tests.bt4.reproduce_tc13 import run_case


def test_tc13_protocol_and_time_statistics_match_fixture():
    actual, expected = run_case()

    assert actual == expected
