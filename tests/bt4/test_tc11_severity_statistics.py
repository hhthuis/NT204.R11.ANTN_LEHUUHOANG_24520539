from tests.bt4.reproduce_tc11 import run_case


def test_tc11_total_and_severity_statistics_match_fixture():
    actual, expected = run_case()

    assert actual == expected
