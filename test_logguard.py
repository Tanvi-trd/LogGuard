import unittest
from pathlib import Path
from datetime import date

from parser import parse_log_line, parse_log_file
from detector import detect_suspicious_activity
from reporter import generate_summary, filter_by_period


BASE_DIR = Path(__file__).parent


class TestLogGuard(unittest.TestCase):

    def test_valid_custom_log(self):

        line = (
            "2026-12-09 09:00:01 INFO "
            "LOGIN_SUCCESS user=admin ip=192.168.1.10"
        )

        event = parse_log_line(line)

        self.assertIsNotNone(event)
        self.assertEqual(event["event"], "LOGIN_SUCCESS")
        self.assertEqual(event["ip"], "192.168.1.10")


    def test_invalid_log(self):

        event = parse_log_line("Invalid log entry")

        self.assertIsNone(event)


    def test_invalid_ip(self):

        line = (
            "2026-12-09 09:00:01 INFO "
            "LOGIN_SUCCESS user=admin ip=999.999.999.999"
        )

        self.assertIsNone(parse_log_line(line))


    def test_invalid_timestamp(self):

        line = (
            "2026-15-40 09:00:01 INFO "
            "LOGIN_SUCCESS user=admin ip=192.168.1.10"
        )

        self.assertIsNone(parse_log_line(line))


    def test_linux_log(self):

        line = (
            "Dec  9 09:05:10 ubuntu sshd[1002]: "
            "Failed password for root from "
            "192.168.1.80 port 50121 ssh2"
        )

        event = parse_log_line(line, log_year=2026)

        self.assertIsNotNone(event)
        self.assertEqual(event["event"], "LOGIN_FAILED")
        self.assertEqual(event["username"], "root")


    def test_apache_log(self):

        line = (
            '192.168.1.70 - - '
            '[09/Dec/2026:10:10:02 +0530] '
            '"GET /admin HTTP/1.1" 403 256'
        )

        event = parse_log_line(line)

        self.assertIsNotNone(event)
        self.assertEqual(event["event"], "HTTP_REQUEST")
        self.assertEqual(event["status"], 403)
        self.assertEqual(event["path"], "/admin")


    def test_sample_log_count(self):

        events, invalid = parse_log_file(
            BASE_DIR / "logs" / "sample.log"
        )

        self.assertEqual(len(events), 25)
        self.assertEqual(invalid, 0)


    def test_detection_engine(self):

        events, _ = parse_log_file(
            BASE_DIR / "logs" / "sample.log"
        )

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(alerts), 7)

        detected_rules = {
            alert["rule_id"] for alert in alerts
        }

        expected_rules = {
            "LG001", "LG002", "LG003",
            "LG004", "LG005", "LG006"
        }

        self.assertEqual(
            detected_rules, expected_rules
        )


    def test_severity_distribution(self):

        events, _ = parse_log_file(
            BASE_DIR / "logs" / "sample.log"
        )

        alerts = detect_suspicious_activity(events)

        summary = generate_summary(events, alerts)

        self.assertEqual(summary["high_alerts"], 2)
        self.assertEqual(summary["medium_alerts"], 3)
        self.assertEqual(summary["low_alerts"], 2)


    def test_linux_detection(self):

        events, invalid = parse_log_file(
            BASE_DIR / "logs" / "linux_auth.log",
            log_year=2026
        )

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(events), 10)
        self.assertEqual(invalid, 0)
        self.assertEqual(len(alerts), 5)


    def test_apache_detection(self):

        events, invalid = parse_log_file(
            BASE_DIR / "logs" / "apache_access.log"
        )

        alerts = detect_suspicious_activity(events)

        self.assertEqual(len(events), 10)
        self.assertEqual(invalid, 0)
        self.assertEqual(len(alerts), 2)


    def test_daily_report_filter(self):

        events, _ = parse_log_file(
            BASE_DIR / "logs" / "sample.log"
        )

        filtered = filter_by_period(
            events, "daily", date(2026, 12, 10)
        )

        self.assertEqual(len(filtered), 4)


    def test_weekly_report_filter(self):

        events, _ = parse_log_file(
            BASE_DIR / "logs" / "sample.log"
        )

        filtered = filter_by_period(
            events, "weekly", date(2026, 12, 10)
        )

        self.assertEqual(len(filtered), 25)


    def test_empty_log_analysis(self):

        alerts = detect_suspicious_activity([])

        self.assertEqual(alerts, [])


    def test_normal_login_no_alert(self):

        event = parse_log_line(
            "2026-12-09 10:00:00 INFO "
            "LOGIN_SUCCESS user=admin ip=192.168.1.10"
        )

        alerts = detect_suspicious_activity([event])

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
