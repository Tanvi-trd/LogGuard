# LogGuard – Security Log Analyzer & Suspicious Activity Detector

## Project Overview

LogGuard is a Python-based defensive cybersecurity application designed to analyze security logs, identify suspicious activities, classify security alerts and generate security reports. The application provides an interactive web dashboard that helps users monitor authentication events, investigate potentially suspicious IP addresses and understand security threats.

This project was developed as part of the InternNova six-week Cybersecurity Internship.

## Features

- Multi-format security log parsing and normalization.
- Linux SSH authentication log analysis.
- Apache web-server access log analysis.
- Custom security log support.
- Rule-based suspicious activity detection.
- Time-based security event correlation.
- High, Medium and Low severity classification.
- Interactive security monitoring dashboard.
- Log file upload and analysis.
- Alert searching and severity filtering.
- Suspicious source IP identification.
- Daily and weekly security report generation.
- TXT, CSV and JSON report exports.
- Defensive security recommendations.
- Automated unit testing.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Log parsing, detection and reporting |
| Flask | Backend and REST API development |
| HTML | Dashboard structure |
| CSS | Responsive dashboard styling and charts |
| JavaScript | Frontend functionality and API integration |
| Regular Expressions | Log parsing and pattern matching |
| Unittest | Automated testing |
| Git and GitHub | Version control |

## Detection Rules

| Rule ID | Suspicious Activity | Detection Threshold | Severity |
|---|---|---|---|
| LG001 | Repeated Failed Logins | 3 failures within 60 seconds | Medium |
| LG002 | Possible Brute-Force Attack | 5 failures within 60 seconds | High |
| LG003 | Suspicious Successful Login | Successful login within 5 minutes of a correlated brute-force attempt | High |
| LG004 | Possible Web Scanning | 5 distinct URL paths within 10 seconds | Medium |
| LG005 | Repeated Forbidden Access | 3 HTTP 403 responses within 60 seconds | Medium |
| LG006 | Unusual Login Time | Successful login between 10 PM and 6 AM | Low |

## System Architecture

```text
Security Log Files
        |
        v
Multi-format Log Parser
        |
        v
Normalized Security Events
        |
        v
Rule-based Detection Engine
        |
        v
Security Alerts and Severity Classification
        |
        +--------------------+
        |                    |
        v                    v
Flask Web Dashboard    Report Generator
                             |
                             v
                       TXT / CSV / JSON
```

## Project Structure

```text
LogGuard/
├── logs/
│   ├── sample.log
│   ├── linux_auth.log
│   └── apache_access.log
├── reports/
├── static/
│   ├── style.css
│   └── script.js
├── templates/
│   └── index.html
├── app.py
├── parser.py
├── detector.py
├── reporter.py
├── test_logguard.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Tanvi-trd/LogGuard.git
cd LogGuard
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python app.py
```

Open the following URL in your browser:

http://127.0.0.1:5000

## Usage

1. Launch the LogGuard dashboard.
2. Analyze the default sample security logs.
3. Upload a supported custom, Linux SSH or Apache log file.
4. Review security statistics and detected alerts.
5. Filter alerts by severity or search for specific IP addresses.
6. Select a daily or weekly reporting period.
7. Download the security report in TXT, CSV or JSON format.

## Sample Analysis Results

| Metric | Result |
|---|---:|
| Total Events Analyzed | 25 |
| Total Security Alerts | 7 |
| High Severity Alerts | 2 |
| Medium Severity Alerts | 3 |
| Low Severity Alerts | 2 |
| Unique Suspicious IP Addresses | 4 |
| Failed Login Attempts | 7 |
| Invalid Log Entries | 0 |

## Security Measures

- File extension validation.
- Maximum upload size restriction.
- Log content validation.
- IP address and timestamp validation.
- Fixed upload filename to reduce path traversal risks.
- API parameter validation.
- Safe DOM rendering using textContent.
- Basic CSV formula injection protection.
- Localhost-only server binding.
- Disabled Flask debug mode.
- Exclusion of uploaded logs and generated reports from version control.

## Testing

Run the automated unit tests using:

```bash
python test_logguard.py
```

The project includes 15 automated unit tests covering log parsing, malformed inputs, detection rules, severity classification and report filtering.

Manual testing includes file upload validation, oversized file rejection, dashboard functionality, API validation and report downloads.

## Learning Outcomes

- Security log analysis and normalization.
- Rule-based threat detection.
- Security event correlation using sliding time windows.
- Brute-force and suspicious authentication activity identification.
- Security alert classification and investigation.
- Defensive security reporting.
- Secure web application development.
- Fundamentals of SOC and SIEM operations.

## Limitations

- Detection is based on predefined rules and thresholds.
- Alerts indicate potentially suspicious behavior, not confirmed attacks.
- Windows Event Log support is not currently implemented.
- Linux authentication logs without a year use the current system year by default.
- Cross-time-zone log correlation is not supported.
- The application is designed for local, single-user operation.
- Testing is performed using synthetic security logs.

## Future Enhancements

- Real-time log monitoring.
- Windows Event Log integration.
- Configurable detection rules through the dashboard.
- Email notifications for high-severity alerts.
- Database integration for historical security events.
- IP reputation integration.
- Advanced anomaly detection.

## Disclaimer

LogGuard is developed for educational and defensive cybersecurity purposes. Users should analyze only logs they are authorized to access. The included sample datasets are synthetic and do not represent actual security incidents.

## Author

**Tanvi Rukmayya Devadiga**

Computer Science and Engineering

Cybersecurity Internship Project – InternNova

GitHub: https://github.com/Tanvi-trd