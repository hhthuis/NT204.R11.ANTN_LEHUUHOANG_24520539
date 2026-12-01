from tests.bt4.reproduce_tc09 import run_case


def test_tc09_persist_and_reload_keeps_every_alert_field():
    actual, expected = run_case()

    assert actual == expected
