import pytest

from tests.bt3.reproduce_task02 import CASES, replay_case


@pytest.mark.parametrize("name", CASES)
def test_adapter_consumes_real_lab2_pipeline_output_from_existing_pcaps(name):
    rows = replay_case(name)
    inputs = [row["engine_input"] for row in rows]
    contexts = [item["flow"] for item in inputs]
    assert all("payload" in item["buffers"] for item in inputs)
    if name == "tcp-handshake":
        assert [context["established"] for context in contexts] == [False, False, True]
        assert [context["record"]["packet_count"] for context in contexts] == [1, 2, 3]
        assert contexts[-1]["record"]["byte_count"] == 162
    elif name == "tcp-fin":
        assert [context["established"] for context in contexts] == [False, False, True, True, True, True, False]
        assert contexts[-1]["record"]["state"] == "CLOSED"
    elif name == "tcp-rst":
        assert contexts[-1]["record"]["state"] == "RESET" and contexts[-1]["established"] is False
    elif name == "dns-udp":
        assert len(contexts) == 2 and contexts[-1]["record"]["byte_count"] == 172
        assert contexts[0]["record"]["flow_id"] == contexts[1]["record"]["flow_id"]
        assert contexts[0]["client"] == contexts[1]["client"]
        assert all(context["established"] is None for context in contexts)
    elif name == "http-url":
        assert inputs[0]["event"]["decoded"]["http"]["uri"]["text"] == "/search?q=' OR 1=1"
        assert [context["record"]["packet_count"] if context else None for context in contexts] == [1, 2, 3, None, 4]
        assert contexts[0]["established"] is None  # HTTP without observed handshake.
    else:
        assert all(context["server"] == context["record"]["endpoint_a"] for context in contexts)
        assert all(context["direction"] == "forward" and context["established"] is None for context in contexts)
