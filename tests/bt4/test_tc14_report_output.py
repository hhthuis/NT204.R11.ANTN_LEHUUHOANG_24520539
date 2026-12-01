from tests.bt4.reproduce_tc14 import run_case


def test_tc14_json_and_text_reports_are_complete_and_consistent():
    actual_json, expected_json, actual_text, expected_text, consistent = run_case()

    assert actual_json == expected_json
    assert actual_text == expected_text
    assert consistent
