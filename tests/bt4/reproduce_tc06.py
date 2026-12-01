"""BT4 TC06: distinct events remain independent aggregation groups."""

import sys
from pathlib import Path

from tests.bt4.aggregation_case_support import case_main, run_aggregation_case


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC06"


def run_case() -> tuple[dict, dict]:
    return run_aggregation_case(CASE, "TC06")


if __name__ == "__main__":
    sys.exit(case_main(CASE, "TC06"))
