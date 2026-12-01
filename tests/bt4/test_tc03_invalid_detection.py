from tests.bt4.reproduce_tc03 import run_case


def test_tc03_invalid_detection_is_rejected_with_reasons_and_processing_continues():
    actual, expected = run_case()

    assert actual == expected
