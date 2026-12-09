let allAlerts = [];

const getElement = (id) => document.getElementById(id);


// Display notification messages

function showMessage(message, type = "success") {

    const element = getElement("message");

    element.textContent = message;
    element.className = `message-${type}`;
}


// Fetch API data

async function apiRequest(url, options = {}) {

    const response = await fetch(url, options);

    const data = await response.json();

    if (!response.ok || !data.success) {
        throw new Error(data.message || "Request failed.");
    }

    return data;
}


// Load security analysis

async function loadDashboard() {

    try {

        const data = await apiRequest("/api/analyze");

        const summary = data.summary;

        getElement("activeFile").textContent =
            data.filename;

        getElement("totalEvents").textContent =
            summary.total_events;

        getElement("totalAlerts").textContent =
            summary.total_alerts;

        getElement("highAlerts").textContent =
            summary.high_alerts;

        getElement("mediumAlerts").textContent =
            summary.medium_alerts;

        getElement("lowAlerts").textContent =
            summary.low_alerts;

        getElement("suspiciousIPs").textContent =
            summary.unique_suspicious_ips;

        getElement("failedLogins").textContent =
            summary.failed_logins;

        getElement("successfulLogins").textContent =
            summary.successful_logins;

        getElement("invalidLogs").textContent =
            data.invalid_lines;

        getElement("reportDate").value =
            data.latest_date || "";

        allAlerts = data.alerts;

        renderAlerts();

        renderSeverityChart(summary);

        renderActivityChart(
            summary.alert_distribution
        );

        renderSuspiciousIPs(
            summary.suspicious_ips
        );

    } catch (error) {

        showMessage(error.message, "error");

    }
}


// Create table cell safely

function createCell(value) {

    const cell = document.createElement("td");

    cell.textContent = value ?? "N/A";

    return cell;
}


// Display and filter security alerts

function renderAlerts() {

    const table = getElement("alertsTable");

    const severity =
        getElement("severityFilter").value;

    const search =
        getElement("searchAlert").value
            .trim()
            .toLowerCase();

    table.replaceChildren();

    const filteredAlerts = allAlerts.filter(alert => {

        const matchesSeverity =
            severity === "All" ||
            alert.severity === severity;

        const searchableText = [
            alert.rule_id,
            alert.ip,
            alert.username,
            alert.alert_type,
            alert.description
        ].join(" ").toLowerCase();

        return matchesSeverity &&
            searchableText.includes(search);
    });

    if (filteredAlerts.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No matching security alerts found."
        );

        cell.colSpan = 8;

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    filteredAlerts.forEach(alert => {

        const row = document.createElement("tr");

        row.appendChild(createCell(alert.rule_id));
        row.appendChild(createCell(alert.timestamp));
        row.appendChild(createCell(alert.ip));
        row.appendChild(createCell(alert.username));
        row.appendChild(createCell(alert.alert_type));

        const severityCell =
            document.createElement("td");

        const badge = document.createElement("span");

        badge.textContent = alert.severity;

        badge.classList.add("severity");

        const severityName =
            alert.severity.toLowerCase();

        if (["high", "medium", "low"]
            .includes(severityName)) {

            badge.classList.add(
                `severity-${severityName}`
            );
        }

        severityCell.appendChild(badge);

        row.appendChild(severityCell);

        row.appendChild(
            createCell(alert.description)
        );

        row.appendChild(
            createCell(alert.recommendation)
        );

        table.appendChild(row);

    });
}


// Generate severity donut chart

function renderSeverityChart(summary) {

    const total = summary.total_alerts;

    const high = summary.high_alerts;
    const medium = summary.medium_alerts;
    const low = summary.low_alerts;

    getElement("chartTotal").textContent = total;
    getElement("legendHigh").textContent = high;
    getElement("legendMedium").textContent = medium;
    getElement("legendLow").textContent = low;

    const chart = getElement("severityChart");

    if (total === 0) {

        chart.style.background = "#263449";

        return;
    }

    const highEnd = high / total * 100;

    const mediumEnd =
        (high + medium) / total * 100;

    chart.style.background = `conic-gradient(
        #ef4444 0% ${highEnd}%,
        #f59e0b ${highEnd}% ${mediumEnd}%,
        #22c55e ${mediumEnd}% 100%
    )`;
}


// Generate activity distribution chart

function renderActivityChart(distribution) {

    const container =
        getElement("activityChart");

    container.replaceChildren();

    const entries =
        Object.entries(distribution);

    if (entries.length === 0) {

        container.textContent =
            "No suspicious activities detected.";

        return;
    }

    const maxCount = Math.max(
        ...entries.map(entry => entry[1])
    );

    entries.forEach(([name, count]) => {

        const item = document.createElement("div");
        item.className = "bar-item";

        const label = document.createElement("div");
        label.className = "bar-label";

        const title = document.createElement("span");
        title.textContent = name;

        const value = document.createElement("span");
        value.textContent = count;

        label.append(title, value);

        const track = document.createElement("div");
        track.className = "bar-track";

        const fill = document.createElement("div");
        fill.className = "bar-fill";

        fill.style.width =
            `${count / maxCount * 100}%`;

        track.appendChild(fill);

        item.append(label, track);

        container.appendChild(item);

    });
}


// Display suspicious IP addresses

function renderSuspiciousIPs(ips) {

    const table = getElement("ipTable");

    table.replaceChildren();

    const entries = Object.entries(ips);

    if (entries.length === 0) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No suspicious IP addresses found."
        );

        cell.colSpan = 2;

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    entries.sort((a, b) => b[1] - a[1]);

    entries.forEach(([ip, count]) => {

        const row = document.createElement("tr");

        row.append(
            createCell(ip),
            createCell(count)
        );

        table.appendChild(row);

    });
}


// Upload a new log file

async function uploadLog() {

    const fileInput = getElement("logFile");

    const file = fileInput.files[0];

    if (!file) {

        showMessage(
            "Please select a log file.",
            "error"
        );

        return;
    }

    if (file.size > 5 * 1024 * 1024) {

        showMessage(
            "File exceeds the 5 MB upload limit.",
            "error"
        );

        return;
    }

    const formData = new FormData();

    formData.append("file", file);

    const button = getElement("uploadBtn");

    button.disabled = true;
    button.textContent = "Analyzing...";

    try {

        const data = await apiRequest(
            "/api/upload",
            {
                method: "POST",
                body: formData
            }
        );

        await loadDashboard();

        showMessage(
            `Upload successful. ${data.valid_events} valid ` +
            `events and ${data.invalid_lines} invalid entries.`
        );

        fileInput.value = "";

    } catch (error) {

        showMessage(error.message, "error");

    } finally {

        button.disabled = false;
        button.textContent = "Upload & Analyze";
    }
}


// Restore the sample log

async function resetLogs() {

    try {

        await apiRequest(
            "/api/reset",
            { method: "POST" }
        );

        await loadDashboard();

        showMessage("Default sample log restored.");

    } catch (error) {

        showMessage(error.message, "error");
    }
}


// Download security reports

async function downloadReport() {

    const period =
        getElement("reportPeriod").value;

    const format =
        getElement("reportFormat").value;

    const date =
        getElement("reportDate").value;

    const button =
        getElement("downloadBtn");

    let url =
        `/api/report/${period}/${format}`;

    if (date) {

        url += `?date=${encodeURIComponent(date)}`;
    }

    button.disabled = true;
    button.textContent = "Generating...";

    try {

        const response = await fetch(url);

        if (!response.ok) {

            const data = await response.json();

            throw new Error(
                data.message || "Report generation failed."
            );
        }

        const blob = await response.blob();

        const downloadUrl =
            URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = downloadUrl;

        link.download =
            `LogGuard_${period}_${date || "latest"}.${format}`;

        document.body.appendChild(link);

        link.click();

        link.remove();

        setTimeout(() => {
            URL.revokeObjectURL(downloadUrl);
        }, 1000);

        showMessage("Security report generated successfully.");

    } catch (error) {

        showMessage(error.message, "error");

    } finally {

        button.disabled = false;
        button.textContent = "Download Report";
    }
}


// Initialize dashboard

document.addEventListener("DOMContentLoaded", () => {

    getElement("refreshBtn")
        .addEventListener("click", loadDashboard);

    getElement("uploadBtn")
        .addEventListener("click", uploadLog);

    getElement("resetBtn")
        .addEventListener("click", resetLogs);

    getElement("downloadBtn")
        .addEventListener("click", downloadReport);

    getElement("severityFilter")
        .addEventListener("change", renderAlerts);

    getElement("searchAlert")
        .addEventListener("input", renderAlerts);

    loadDashboard();

});