"""TC02: syntax errors are marked invalid with a reason; parsing continues.

Writes TEST/BT3/TC02/actual.json and compares it with expected.json.
"""

import sys

from tests.bt3.rule_case_support import ROOT, main


CASE = ROOT / "TEST" / "BT3" / "TC02"


if __name__ == "__main__":
    sys.exit(main("TC02", CASE, __doc__))
