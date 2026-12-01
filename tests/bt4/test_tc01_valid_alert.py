from tests.bt4.reproduce_tc01 import run_case


def test_tc01_valid_detections_create_correct_alerts_with_unique_ids():
    actual, expected = run_case()

    assert actual == expected
