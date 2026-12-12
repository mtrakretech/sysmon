import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sysmon_boost as boost  # noqa: E402
import sysmon_core as core  # noqa: E402


def proc(pid, ppid, name, mem, uid=1000):
    return {"pid": pid, "ppid": ppid, "uid": uid, "name": name, "mem": mem}


class Grouping(unittest.TestCase):
    def test_groups_by_name_and_sorts_by_memory(self):
        rows = [proc(10, 1, "chrome", 100), proc(11, 10, "chrome", 50), proc(12, 1, "tg", 120)]
        groups = boost.group_apps(rows, me=999, uid=1000)
        self.assertEqual([(g["name"], g["mem"], g["pids"]) for g in groups],
                         [("chrome", 150, [10, 11]), ("tg", 120, [12])])

    def test_protects_desktop_own_ancestors_and_other_users(self):
        rows = [proc(5, 1, "gnome-shell", 900), proc(20, 1, "claude", 500),
                proc(21, 20, "bash", 5), proc(22, 21, "sysmon", 5),
                proc(23, 1, "claude", 300), proc(30, 1, "mariadbd", 800, uid=0),
                proc(40, 1, "chrome", 10)]
        groups = boost.group_apps(rows, me=22, uid=1000)
        self.assertEqual([g["name"] for g in groups], ["chrome"])


class Swap(unittest.TestCase):
    def test_flush_only_when_it_fits(self):
        gib = 1024 ** 3
        self.assertTrue(boost.can_flush_swap(available=6 * gib, swap_used=2 * gib))
        self.assertFalse(boost.can_flush_swap(available=4 * gib, swap_used=4 * gib))
        self.assertFalse(boost.can_flush_swap(available=8 * gib, swap_used=0))


class Tmp(unittest.TestCase):
    def test_only_old_entries(self):
        with tempfile.TemporaryDirectory() as d:
            old, new = os.path.join(d, "old"), os.path.join(d, "new")
            for p in (old, new):
                open(p, "w").close()
            past = time.time() - 3 * 86400
            os.utime(old, (past, past))
            self.assertEqual(core._tmp_paths(d), [old])

    def test_recent_file_keeps_old_folder(self):
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "session")
            os.mkdir(sub)
            open(os.path.join(sub, "live"), "w").close()
            past = time.time() - 3 * 86400
            os.utime(sub, (past, past))
            self.assertEqual(core._tmp_paths(d), [])


if __name__ == "__main__":
    unittest.main()
