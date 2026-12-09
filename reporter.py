import csv
import json
from datetime import datetime, timedelta
from pathlib import Path
from collections import Counter

from parser import parse_log_file
from detector import detect_suspicious_activity


# Directory for generated reports
REPORT_DIR = Path(__file__).parent / "reports"
REPORT_DIR.mkdir(exist_ok=True)


def filter_by_period(records, period, reference_date):
    """Filter records for daily or weekly reporting."""

    end_date = reference_date

    if period == "daily":
        start_date = end_date

    elif period == "weekly":
        start_date = end_date - timedelta(days=6)

    else:
        raise ValueError("Invalid reporting period")

    return [
        record for record in records
        if start_date <= record["timestamp"].date() <= end_date
    ]


def generate_summary(events, alerts):
    """Generate security analysis statistics."""

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    alert_counts = Counter(
        alert["alert_type"] for alert in alerts
    )

    suspicious_ips = Counter(
        alert["ip"] for alert in alerts
    )

    return {
        "total_events": len(events),
        "total_alerts": len(alerts),

        "high_alerts": severity_counts["High"],
        "medium_alerts": severity_counts["Medium"],
        "low_alerts": severity_counts["Low"],

        "successful_logins": sum(
            event["event"] == "LOGIN_SUCCESS"
            for event in events
        ),

        "failed_logins": sum(
            event["event"] == "LOGIN_FAILED"
            for event in events
        ),

        "unique_suspicious_ips": len(suspicious_ips),

        "alert_distribution": dict(alert_counts),

        "suspicious_ips": dict(
            suspicious_ips.most_common()
        )
    }


def generate_txt_report(events, alerts, period, reference_date):
    """Generate a human-readable security report."""

    summary = generate_summary(events, alerts)

    filename = REPORT_DIR / (
        f"LogGuard_{period}_{reference_date}.txt"
    )

    start_date = (
        reference_date - timedelta(days=6)
        if period == "weekly"
        else reference_date
    )

    with open(filename, "w", encoding="utf-8") as file:

        file.write("=" * 70 + "\n")
        file.write("LOGGUARD - SECURITY ANALYSIS REPORT\n")
        file.write("=" * 70 + "\n")

        file.write(f"Report Type: {period.title()}\n")
        file.write(f"Period: {start_date} to {reference_date}\n")
        file.write(
            f"Generated On: {datetime.now():%Y-%m-%d %H:%M:%S}\n"
        )

        file.write("\n1. SECURITY ANALYSIS SUMMARY\n")
        file.write("-" * 70 + "\n")

        file.write(
            f"Total Events: {summary['total_events']}\n"
        )

        file.write(
            f"Total Alerts: {summary['total_alerts']}\n"
        )

        file.write(
            f"High Severity: {summary['high_alerts']}\n"
        )

        file.write(
            f"Medium Severity: {summary['medium_alerts']}\n"
        )

        file.write(
            f"Low Severity: {summary['low_alerts']}\n"
        )

        file.write(
            f"Successful Logins: {summary['successful_logins']}\n"
        )

        file.write(
            f"Failed Logins: {summary['failed_logins']}\n"
        )

        file.write(
            f"Unique Suspicious IPs: "
            f"{summary['unique_suspicious_ips']}\n"
        )

        file.write("\n2. DETECTED SECURITY ALERTS\n")
        file.write("-" * 70 + "\n")

        if not alerts:
            file.write("No suspicious activity detected.\n")

        for index, alert in enumerate(alerts, start=1):

            file.write(f"\nAlert {index}\n")
            file.write(f"Rule ID: {alert['rule_id']}\n")
            file.write(f"Timestamp: {alert['timestamp']}\n")
            file.write(f"Source IP: {alert['ip']}\n")
            file.write(f"Username: {alert['username']}\n")
            file.write(f"Event: {alert['alert_type']}\n")
            file.write(f"Severity: {alert['severity']}\n")
            file.write(f"Description: {alert['description']}\n")

            file.write(
                f"Recommendation: {alert['recommendation']}\n"
            )

            file.write("-" * 70 + "\n")

        file.write("\n3. SUSPICIOUS SOURCE IP ADDRESSES\n")
        file.write("-" * 70 + "\n")

        for ip, count in summary["suspicious_ips"].items():
            file.write(f"{ip}: {count} alert(s)\n")

        file.write("\n4. GENERAL SECURITY RECOMMENDATIONS\n")
        file.write("-" * 70 + "\n")

        recommendations = [
            "Enable multi-factor authentication.",
            "Implement login rate limiting.",
            "Regularly review authentication logs.",
            "Investigate suspicious source IP addresses.",
            "Review access control configurations.",
            "Maintain updated systems and applications.",
            "Continuously monitor security events."
        ]

        for index, recommendation in enumerate(
            recommendations, start=1
        ):
            file.write(f"{index}. {recommendation}\n")

        file.write("\n5. CONCLUSION\n")
        file.write("-" * 70 + "\n")

        file.write(
            f"LogGuard analyzed {summary['total_events']} "
            f"security events and generated "
            f"{summary['total_alerts']} alerts during "
            f"the selected reporting period.\n"
        )

        file.write(
            "Alerts indicate potentially suspicious activity "
            "and require further investigation before "
            "confirming a security incident.\n"
        )

        file.write("=" * 70 + "\n")

    return filename


def generate_csv_report(alerts, period, reference_date):
    """Export security alerts into CSV format."""

    filename = REPORT_DIR / (
        f"LogGuard_{period}_{reference_date}.csv"
    )

    fields = [
        "rule_id",
        "timestamp",
        "ip",
        "username",
        "alert_type",
        "severity",
        "description",
        "recommendation"
    ]

    with open(
        filename, "w", newline="", encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file, fieldnames=fields
        )

        writer.writeheader()

        for alert in alerts:

            # Prevent spreadsheet formula injection
            safe_alert = {}

            for key, value in alert.items():

                value = str(value)

                if value.lstrip().startswith(
                    ("=", "+", "-", "@")
                ) or value.startswith(("\t", "\r", "\n")):
                    value = "'" + value

                safe_alert[key] = value

            writer.writerow(safe_alert)

    return filename


def generate_json_report(events, alerts, period, reference_date):
    """Export summary and alerts into JSON format."""

    filename = REPORT_DIR / (
        f"LogGuard_{period}_{reference_date}.json"
    )

    start_date = (
        reference_date - timedelta(days=6)
        if period == "weekly"
        else reference_date
    )

    report = {
        "project": "LogGuard",
        "report_type": period,
        "start_date": str(start_date),
        "end_date": str(reference_date),
        "generated_at": datetime.now().isoformat(),
        "summary": generate_summary(events, alerts),
        "alerts": alerts
    }

    with open(filename, "w", encoding="utf-8") as file:

        json.dump(
            report,
            file,
            indent=4,
            default=str
        )

    return filename


def generate_reports(events, alerts, period="daily",
                     reference_date=None):
    """Generate reports in TXT, CSV and JSON formats."""

    if reference_date is None:

        reference_date = (
            max(event["timestamp"] for event in events).date()
            if events
            else datetime.now().date()
        )

    filtered_events = filter_by_period(
        events, period, reference_date
    )

    filtered_alerts = filter_by_period(
        alerts, period, reference_date
    )

    return {
        "txt": generate_txt_report(
            filtered_events, filtered_alerts,
            period, reference_date
        ),

        "csv": generate_csv_report(
            filtered_alerts, period, reference_date
        ),

        "json": generate_json_report(
            filtered_events, filtered_alerts,
            period, reference_date
        )
    }


# Test report generation independently
if __name__ == "__main__":

    log_path = (
        Path(__file__).parent / "logs" / "sample.log"
    )

    events, invalid_lines = parse_log_file(log_path)

    alerts = detect_suspicious_activity(events)

    print("=" * 65)
    print("LOGGUARD - SECURITY REPORT GENERATOR")
    print("=" * 65)

    for period in ["daily", "weekly"]:

        generated_files = generate_reports(
            events, alerts, period
        )

        print(f"\n{period.upper()} REPORTS GENERATED:")

        for format_type, file_path in generated_files.items():

            print(
                f"{format_type.upper()}: {file_path.name}"
            )

    print("\nAll reports generated successfully!")
    print(f"Reports saved in: {REPORT_DIR}")
    print("=" * 65)
