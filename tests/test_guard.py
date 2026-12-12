import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sysmon_guard import Guard  # noqa: E402

CFG = {"thr_mem": 90, "thr_swap": 80, "thr_temp": 85, "thr_disk": 90, "guard_cool": True}


def reading(mem=50, swap=10, temp=50, disk=50):
    return {"mem": mem, "swap": swap, "temp": temp, "disk": disk}


def feed(guard, n, start=0, **kw):
    events = []
    for i in range(n):
        events += guard.step(reading(**kw), CFG, start + i * 5)
    return events


class Rules(unittest.TestCase):
    def test_brief_spike_is_ignored(self):
        self.assertEqual(feed(Guard(), 2, temp=95, mem=95), [])

    def test_sustained_memory_alerts_once_then_again_after_cooldown(self):
        g = Guard()
        self.assertEqual(feed(g, 10, mem=95), ["mem"])
        self.assertEqual(feed(g, 1, start=700, mem=95), ["mem"])

    def test_high_swap_alone_is_quiet_while_ram_is_free(self):
        self.assertEqual(feed(Guard(), 10, swap=99, mem=50), [])
        self.assertEqual(feed(Guard(), 10, swap=99, mem=80), ["mem"])

    def test_cools_once_and_restores_only_after_real_cooling(self):
        g = Guard()
        self.assertEqual(feed(g, 5, temp=90), ["cool", "temp"])
        self.assertEqual(feed(g, 10, temp=78), [])
        self.assertEqual(feed(g, 6, temp=60), ["restore"])

    def test_cooling_can_be_switched_off(self):
        g = Guard()
        events = []
        for i in range(5):
            events += g.step(reading(temp=90), dict(CFG, guard_cool=False), i)
        self.assertEqual(events, ["temp"])


if __name__ == "__main__":
    unittest.main()
