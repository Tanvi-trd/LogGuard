from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from parser import parse_log_file


# Configurable detection thresholds
FAILED_LOGIN_THRESHOLD = 3
BRUTE_FORCE_THRESHOLD = 5
LOGIN_WINDOW = 60

SCAN_THRESHOLD = 5
SCAN_WINDOW = 10

FORBIDDEN_THRESHOLD = 3
FORBIDDEN_WINDOW = 60

SUSPICIOUS_LOGIN_WINDOW = 300


def create_alert(rule_id, event, alert_type, severity,
                 description, recommendation):
    """Create a structured security alert."""

    return {
        "rule_id": rule_id,
        "timestamp": event["timestamp"],
        "ip": event["ip"],
        "username": event["username"],
        "alert_type": alert_type,
        "severity": severity,
        "description": description,
        "recommendation": recommendation
    }


def remove_expired(queue, current_time, seconds):
    """Remove events outside the specified time window."""

    while queue and (
        current_time - queue[0]["timestamp"]
    ).total_seconds() > seconds:
        queue.popleft()


def detect_suspicious_activity(events):
    """Analyze parsed logs and generate security alerts."""

    alerts = []

    failed_logins = defaultdict(deque)
    http_requests = defaultdict(deque)
    forbidden_requests = defaultdict(deque)

    brute_force_times = {}

    events = sorted(
        events, key=lambda event: event["timestamp"]
    )

    for event in events:

        ip = event["ip"]
        username = event["username"]
        timestamp = event["timestamp"]
        event_type = event["event"]

        # ---------------------------------------
        # RULE 1 AND RULE 2: Failed logins
        # ---------------------------------------

        if event_type == "LOGIN_FAILED":

            queue = failed_logins[ip]

            remove_expired(
                queue, timestamp, LOGIN_WINDOW
            )

            previous_count = len(queue)

            queue.append(event)

            count = len(queue)

            if previous_count < FAILED_LOGIN_THRESHOLD <= count:

                alerts.append(create_alert(
                    "LG001",
                    event,
                    "Repeated Failed Logins",
                    "Medium",
                    f"{count} failed login attempts "
                    f"from {ip} within 60 seconds.",
                    "Review authentication logs and "
                    "monitor further login attempts."
                ))

            if previous_count < BRUTE_FORCE_THRESHOLD <= count:

                alerts.append(create_alert(
                    "LG002",
                    event,
                    "Possible Brute-Force Attack",
                    "High",
                    f"{count} failed login attempts "
                    f"from {ip} within 60 seconds.",
                    "Investigate the source IP, enable "
                    "rate limiting and enforce MFA."
                ))

            if count >= BRUTE_FORCE_THRESHOLD:

                # Track accounts involved in the burst
                for failure in queue:
                    key = (ip, failure["username"])
                    brute_force_times[key] = timestamp

        # ---------------------------------------
        # RULE 3: Suspicious successful login
        # ---------------------------------------

        elif event_type == "LOGIN_SUCCESS":

            key = (ip, username)

            if key in brute_force_times:

                time_difference = (
                    timestamp - brute_force_times[key]
                )

                if time_difference <= timedelta(
                    seconds=SUSPICIOUS_LOGIN_WINDOW
                ):

                    alerts.append(create_alert(
                        "LG003",
                        event,
                        "Suspicious Successful Login",
                        "High",
                        f"Account {username} successfully "
                        f"logged in after repeated failures "
                        f"from {ip}.",
                        "Verify account ownership, review "
                        "session activity and investigate "
                        "possible account compromise."
                    ))

                del brute_force_times[key]

            # -----------------------------------
            # RULE 6: Unusual login time
            # -----------------------------------

            if timestamp.hour >= 22 or timestamp.hour < 6:

                alerts.append(create_alert(
                    "LG006",
                    event,
                    "Unusual Login Time",
                    "Low",
                    f"Account {username} logged in "
                    f"outside configured working hours.",
                    "Verify whether the login was "
                    "expected or authorized."
                ))

        # ---------------------------------------
        # RULE 4: Possible web scanning
        # ---------------------------------------

        elif event_type == "HTTP_REQUEST":

            queue = http_requests[ip]

            remove_expired(
                queue, timestamp, SCAN_WINDOW
            )

            previous_paths = {
                request["path"] for request in queue
            }

            queue.append(event)

            unique_paths = {
                request["path"] for request in queue
            }

            if len(previous_paths) < SCAN_THRESHOLD <= len(unique_paths):

                alerts.append(create_alert(
                    "LG004",
                    event,
                    "Possible Web Scanning",
                    "Medium",
                    f"{len(unique_paths)} distinct URL "
                    f"paths accessed from {ip} "
                    f"within 10 seconds.",
                    "Review requested resources and "
                    "consider appropriate rate limiting."
                ))

            # -----------------------------------
            # RULE 5: Repeated forbidden access
            # -----------------------------------

            if event["status"] == 403:

                queue = forbidden_requests[ip]

                remove_expired(
                    queue, timestamp, FORBIDDEN_WINDOW
                )

                previous_count = len(queue)

                queue.append(event)

                if previous_count < FORBIDDEN_THRESHOLD <= len(queue):

                    alerts.append(create_alert(
                        "LG005",
                        event,
                        "Repeated Forbidden Access",
                        "Medium",
                        f"{len(queue)} HTTP 403 responses "
                        f"from {ip} within 60 seconds.",
                        "Review access control settings "
                        "and investigate repeated attempts "
                        "to access restricted resources."
                    ))

    return alerts


# Test the detection engine independently
if __name__ == "__main__":

    file_path = Path(__file__).parent / "logs" / "sample.log"

    events, invalid_lines = parse_log_file(file_path)

    alerts = detect_suspicious_activity(events)

    print("=" * 65)
    print("LOGGUARD - SUSPICIOUS ACTIVITY DETECTOR")
    print("=" * 65)

    for alert in alerts:

        print(f"\nRule ID        : {alert['rule_id']}")
        print(f"Timestamp      : {alert['timestamp']}")
        print(f"Source IP      : {alert['ip']}")
        print(f"Username       : {alert['username']}")
        print(f"Alert Type     : {alert['alert_type']}")
        print(f"Severity       : {alert['severity']}")
        print(f"Description    : {alert['description']}")
        print(f"Recommendation : {alert['recommendation']}")
        print("-" * 65)

    print("\nSECURITY ANALYSIS SUMMARY")
    print("=" * 65)

    print(f"Total events analyzed : {len(events)}")
    print(f"Invalid log entries   : {invalid_lines}")
    print(f"Total alerts          : {len(alerts)}")

    for severity in ["High", "Medium", "Low"]:

        count = sum(
            1 for alert in alerts
            if alert["severity"] == severity
        )

        print(f"{severity} severity alerts : {count}")

    print("=" * 65)
