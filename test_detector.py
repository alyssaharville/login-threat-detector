import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from detector import detect, read_log

START = datetime(2026, 1, 1)


def event(seconds, user="a", ip="192.0.2.1", result="failure"):
    return {"time": START + timedelta(seconds=seconds), "user": user,
            "ip": ip, "result": result}


def rules(events):
    return [a["rule"] for a in detect(events)]


class DetectorTests(unittest.TestCase):
    def test_brute_force_needs_five_failures(self):
        self.assertEqual(rules([event(i) for i in range(4)]), [])
        self.assertEqual(rules([event(i) for i in range(5)]), ["Brute force"])

    def test_slow_failures_are_not_flagged(self):
        self.assertEqual(rules([event(i * 600) for i in range(10)]), [])

    def test_spraying(self):
        self.assertEqual(rules([event(i, user=f"u{i}") for i in range(5)]),
                         ["Password spraying"])

    def test_success_after_attack_is_critical(self):
        events = [event(i) for i in range(5)] + [event(60, result="success")]
        self.assertEqual(detect(events)[0]["severity"], "Critical")

    def test_success_from_a_different_source_is_not_linked(self):
        events = [event(i) for i in range(5)]
        events.append(event(60, ip="192.0.2.9", result="success"))
        self.assertEqual(rules(events), ["Brute force"])

    def test_bad_rows_are_skipped_and_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log.csv"
            path.write_text("timestamp,user,source_ip,result\n"
                            "2026-01-01T00:00:00,a,192.0.2.1,success\n"
                            "not-a-date,a,192.0.2.1,failure\n"
                            "2026-01-01T00:00:01,a\n")
            events, skipped = read_log(path)
        self.assertEqual((len(events), skipped), (1, 2))


if __name__ == "__main__":
    unittest.main()
