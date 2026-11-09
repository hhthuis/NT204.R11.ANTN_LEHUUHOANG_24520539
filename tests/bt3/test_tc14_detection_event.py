import json

from tests.bt3.reproduce_tc14 import CASE, comparable, expected_view, run


def test_tc14_detection_events_have_every_required_field(tmp_path):
    saved = run(tmp_path)

    assert comparable(saved) == expected_view(json.loads((CASE / "expected.json").read_text(encoding="utf-8")))
    pdf_example = next(line for line in saved if line["sid"] == 100001)
    assert pdf_example["msg"] == "Directory traversal detected" and pdf_example["priority"] == 1
    assert (pdf_example["src"], pdf_example["dst"]) == ({"ip": "10.0.0.5", "port": 52133},
                                                        {"ip": "192.168.1.20", "port": 80})
    assert pdf_example["protocol"] == "TCP" and pdf_example["application_protocol"] == "HTTP"
    assert pdf_example["match"]["contents"][0]["pattern"] == {"base64": "Li4v", "length": 3}  # "../"
