import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sysmon_core as core  # noqa: E402
import sysmon_guard as guard  # noqa: E402

FAKE = ("MemTotal: 16000000 kB\nMemAvailable: 4000000 kB\n"
        "SwapTotal: 4000000 kB\nSwapFree: 1000000 kB\n")


class RealMeminfo(unittest.TestCase):
    def test_guard_reading_uses_parsed_keys(self):
        with mock.patch.object(core, "read", return_value=FAKE), \
                mock.patch.object(core, "read_temps", return_value={}):
            r = guard.take_reading()
        self.assertEqual((round(r["mem"]), round(r["swap"])), (75, 75))


if __name__ == "__main__":
    unittest.main()
