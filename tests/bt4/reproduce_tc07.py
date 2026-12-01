"""BT4 TC07: repeated detections in one window increment one Alert group."""

import sys
from pathlib import Path

from tests.bt4.aggregation_case_support import case_main, run_aggregation_case


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC07"


def run_case() -> tuple[dict, dict]:
    return run_aggregation_case(CASE, "TC07")


if __name__ == "__main__":
    sys.exit(case_main(CASE, "TC07"))
