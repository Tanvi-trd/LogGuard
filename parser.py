import re
from datetime import datetime
from pathlib import Path
from ipaddress import ip_address


# Custom LogGuard format
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<level>[A-Z]+) "
    r"(?P<event>[A-Z_]+)"
    r"(?: (?P<details>.*))?$"
)


# Linux SSH authentication format
LINUX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2} "
    r"\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<action>Failed|Accepted) "
    r"(?:password|publickey) for "
    r"(?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+)"
)


# Apache common and combined access log formats
APACHE_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) '
    r'[^"]+" (?P<status>\d{3}) \S+'
)


def create_event(timestamp, level, event,
                 username, ip, path="N/A",
                 status=None):
    """Normalize different logs into one format."""

    return {
        "timestamp": timestamp,
        "level": level,
        "event": event,
        "username": username,
        "ip": str(ip_address(ip)),
        "path": path,
        "status": status
    }


def parse_custom_log(line):
    """Parse the original LogGuard format."""

    match = LOG_PATTERN.fullmatch(line)

    if not match:
        return None

    data = match.groupdict()

    details = dict(
        re.findall(
            r"(\w+)=([^\s]+)",
            data["details"] or ""
        )
    )

    timestamp = datetime.strptime(
        data["timestamp"],
        "%Y-%m-%d %H:%M:%S"
    )

    status = (
        int(details["status"])
        if "status" in details
        else None
    )

    return create_event(
        timestamp,
        data["level"],
        data["event"],
        details.get("user", "N/A"),
        details["ip"],
        details.get("path", "N/A"),
        status
    )


def parse_linux_log(line, log_year):
    """Parse Linux SSH authentication logs."""

    match = LINUX_PATTERN.match(line)

    if not match:
        return None

    data = match.groupdict()

    timestamp = datetime.strptime(
        f"{log_year} {data['timestamp']}",
        "%Y %b %d %H:%M:%S"
    )

    failed = data["action"] == "Failed"

    return create_event(
        timestamp,
        "WARNING" if failed else "INFO",
        "LOGIN_FAILED" if failed else "LOGIN_SUCCESS",
        data["user"],
        data["ip"]
    )


def parse_apache_log(line):
    """Parse Apache web-server access logs."""

    match = APACHE_PATTERN.match(line)

    if not match:
        return None

    data = match.groupdict()

    timestamp = datetime.strptime(
        data["timestamp"],
        "%d/%b/%Y:%H:%M:%S %z"
    )

    # Preserve the recorded local wall-clock time
    timestamp = timestamp.replace(tzinfo=None)

    status = int(data["status"])

    return create_event(
        timestamp,
        "WARNING" if status >= 400 else "INFO",
        "HTTP_REQUEST",
        data["user"] if data["user"] != "-" else "N/A",
        data["ip"],
        data["path"].split("?")[0],
        status
    )


def parse_log_line(line, log_year=None):
    """Automatically recognize supported log formats."""

    line = line.strip()

    if log_year is None:
        log_year = datetime.now().year

    try:

        event = parse_custom_log(line)

        if event is not None:
            return event

        event = parse_linux_log(line, log_year)

        if event is not None:
            return event

        event = parse_apache_log(line)

        if event is not None:
            return event

    except (ValueError, KeyError):
        return None

    return None


def parse_log_file(file_path, log_year=None):
    """Read and normalize all supported log entries."""

    events = []
    invalid_lines = 0

    with open(
        file_path, "r", encoding="utf-8-sig"
    ) as file:

        for line in file:

            if not line.strip():
                continue

            event = parse_log_line(line, log_year)

            if event is not None:
                events.append(event)
            else:
                invalid_lines += 1

    events.sort(
        key=lambda event: event["timestamp"]
    )

    return events, invalid_lines


# Independent parser testing
if __name__ == "__main__":

    import sys

    file_path = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else Path(__file__).parent / "logs" / "sample.log"
    )

    try:

        events, invalid_lines = parse_log_file(file_path)

        print("=" * 65)
        print("LOGGUARD - MULTI-FORMAT LOG PARSER")
        print("=" * 65)

        for event in events:

            print(
                f"{event['timestamp']} | "
                f"{event['level']} | "
                f"{event['event']} | "
                f"IP: {event['ip']} | "
                f"User: {event['username']} | "
                f"Path: {event['path']} | "
                f"Status: {event['status']}"
            )

        print("=" * 65)
        print(f"Total valid events: {len(events)}")
        print(f"Invalid log entries: {invalid_lines}")
        print("=" * 65)

    except OSError as error:

        print(f"Unable to read log file: {error}")
