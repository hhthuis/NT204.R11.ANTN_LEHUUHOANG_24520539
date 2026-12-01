"""BT4 TC04: severity below the configured minimum is not stored."""

import sys
from pathlib import Path

from tests.bt4.manager_case_support import case_main, run_manager_case


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC04"


def run_case() -> tuple[dict, dict]:
    return run_manager_case(CASE, "TC04")


if __name__ == "__main__":
    sys.exit(case_main(CASE, "TC04"))
