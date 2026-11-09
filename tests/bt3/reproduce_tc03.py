"""TC03: keywords outside the subset are unsupported; no crash, no partial rule.

Writes TEST/BT3/TC03/actual.json and compares it with expected.json.
"""

import sys

from tests.bt3.rule_case_support import ROOT, main


CASE = ROOT / "TEST" / "BT3" / "TC03"


if __name__ == "__main__":
    sys.exit(main("TC03", CASE, __doc__))
