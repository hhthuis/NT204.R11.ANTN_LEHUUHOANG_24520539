from tests.bt4.reproduce_tc12 import run_case


def test_tc12_top_sid_and_ip_rankings_match_fixture():
    actual, expected = run_case()

    assert actual == expected
