from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_file
)

from pathlib import Path
from datetime import datetime
from tempfile import TemporaryDirectory

from parser import parse_log_file
from detector import detect_suspicious_activity
from reporter import generate_summary, generate_reports


app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"

SAMPLE_LOG = LOG_DIR / "sample.log"
UPLOADED_LOG = LOG_DIR / "uploaded.log"

# Limit uploaded files to 5 MB
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {".log", ".txt"}


def get_active_log():
    """Return the uploaded log or default sample log."""

    if UPLOADED_LOG.exists():
        return UPLOADED_LOG

    return SAMPLE_LOG


def analyze_logs(file_path):
    """Parse logs and detect suspicious activities."""

    events, invalid_lines = parse_log_file(file_path)

    alerts = detect_suspicious_activity(events)

    summary = generate_summary(events, alerts)

    return events, alerts, summary, invalid_lines


# ----------------------------------------
# ROUTE 1: Main dashboard
# ----------------------------------------

@app.route("/")
def dashboard():

    return render_template("index.html")


# ----------------------------------------
# ROUTE 2: Analyze active security logs
# ----------------------------------------

@app.route("/api/analyze", methods=["GET"])
def analyze():

    try:

        file_path = get_active_log()

        events, alerts, summary, invalid_lines = (
            analyze_logs(file_path)
        )

        return jsonify({
            "success": True,
            "filename": file_path.name,
            "summary": summary,
            "invalid_lines": invalid_lines,
            "alerts": alerts,
            "events": events,
            "latest_date": (
                events[-1]["timestamp"].date().isoformat()
                if events else None
            )
        })

    except (OSError, UnicodeError):

        return jsonify({
            "success": False,
            "message": "Unable to read the security log."
        }), 500


# ----------------------------------------
# ROUTE 3: Upload security log
# ----------------------------------------

@app.route("/api/upload", methods=["POST"])
def upload_log():

    if "file" not in request.files:

        return jsonify({
            "success": False,
            "message": "No file was provided."
        }), 400

    file = request.files["file"]

    if not file.filename:

        return jsonify({
            "success": False,
            "message": "Please select a log file."
        }), 400

    extension = Path(file.filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:

        return jsonify({
            "success": False,
            "message": "Only .log and .txt files are allowed."
        }), 400

    try:

        # Validate before replacing the active log
        with TemporaryDirectory() as temp_dir:

            temp_path = Path(temp_dir) / "candidate.log"

            file.save(temp_path)

            events, invalid_lines = parse_log_file(
                temp_path
            )

            if not events:

                return jsonify({
                    "success": False,
                    "message": (
                        "No valid log entries found. "
                        "Please check the log format."
                    )
                }), 400

            # Use a fixed filename to avoid path traversal
            UPLOADED_LOG.write_bytes(
                temp_path.read_bytes()
            )

        return jsonify({
            "success": True,
            "message": "Log file uploaded successfully.",
            "valid_events": len(events),
            "invalid_lines": invalid_lines
        })

    except (OSError, UnicodeError):

        return jsonify({
            "success": False,
            "message": "Unable to process the uploaded file."
        }), 400


# ----------------------------------------
# ROUTE 4: Restore sample log
# ----------------------------------------

@app.route("/api/reset", methods=["POST"])
def reset_logs():

    try:

        UPLOADED_LOG.unlink(missing_ok=True)

        return jsonify({
            "success": True,
            "message": "Default sample log restored."
        })

    except OSError:

        return jsonify({
            "success": False,
            "message": "Unable to reset the log."
        }), 500


# ----------------------------------------
# ROUTE 5: Generate and download reports
# ----------------------------------------

@app.route("/api/report/<period>/<file_format>")
def download_report(period, file_format):

    if period not in {"daily", "weekly"}:

        return jsonify({
            "success": False,
            "message": "Invalid reporting period."
        }), 400

    if file_format not in {"txt", "csv", "json"}:

        return jsonify({
            "success": False,
            "message": "Invalid report format."
        }), 400

    try:

        events, alerts, summary, invalid_lines = (
            analyze_logs(get_active_log())
        )

        date_value = request.args.get("date")

        reference_date = None

        if date_value:

            reference_date = datetime.strptime(
                date_value, "%Y-%m-%d"
            ).date()

        generated_files = generate_reports(
            events,
            alerts,
            period,
            reference_date
        )

        report_path = generated_files[file_format]

        return send_file(
            report_path,
            as_attachment=True,
            download_name=report_path.name
        )

    except ValueError:

        return jsonify({
            "success": False,
            "message": "Invalid date. Use YYYY-MM-DD."
        }), 400

    except (OSError, UnicodeError):

        return jsonify({
            "success": False,
            "message": "Unable to generate the report."
        }), 500


# ----------------------------------------
# Handle oversized file uploads
# ----------------------------------------

@app.errorhandler(413)
def file_too_large(error):

    return jsonify({
        "success": False,
        "message": "File exceeds the 5 MB upload limit."
    }), 413


# ----------------------------------------
# Start Flask application
# ----------------------------------------

if __name__ == "__main__":

    print("=" * 60)
    print("LOGGUARD - SECURITY LOG ANALYZER")
    print("=" * 60)
    print("Dashboard: http://127.0.0.1:5000")
    print("Press CTRL+C to stop the server.")
    print("=" * 60)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
