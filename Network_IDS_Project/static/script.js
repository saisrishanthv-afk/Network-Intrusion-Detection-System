
const totalPackets = document.getElementById("totalPackets");
const totalAlerts = document.getElementById("totalAlerts");
const monitoringStatus = document.getElementById("monitoringStatus");

const headerStatus = document.getElementById("headerStatus");
const headerDot = document.getElementById("headerDot");

const startBtn = document.getElementById("startBtn");
const stopBtn = document.getElementById("stopBtn");

const trafficTable = document.getElementById("trafficTable");
const alertList = document.getElementById("alertList");
const portDistribution = document.getElementById("portDistribution");

const monitorMessage = document.getElementById("monitorMessage");
const toast = document.getElementById("toast");


function showToast(message) {
    toast.textContent = message;
    toast.style.display = "block";

    setTimeout(() => {
        toast.style.display = "none";
    }, 3000);
}


function setLoading(button, loading) {
    button.disabled = loading;
}


function updateStatus(status) {

    const running = status === "RUNNING";

    monitoringStatus.textContent = status;
    headerStatus.textContent = status;

    headerDot.classList.toggle("running", running);

    startBtn.disabled = running;
    stopBtn.disabled = !running;

    monitorMessage.textContent = running
        ? "Network traffic monitoring is active."
        : "Monitoring is currently stopped.";
}


function createCell(value, className = "") {

    const cell = document.createElement("td");
    cell.textContent = value ?? "-";

    if (className) {
        cell.className = className;
    }

    return cell;
}


function updateTraffic(packets) {

    trafficTable.replaceChildren();

    if (!packets || packets.length === 0) {

        const row = document.createElement("tr");
        const cell = createCell("Waiting for network traffic...");
        cell.colSpan = 5;
        cell.className = "empty-state";

        row.appendChild(cell);
        trafficTable.appendChild(row);

        return;
    }

    packets.forEach(packet => {

        const row = document.createElement("tr");

        row.appendChild(createCell(packet.source_ip));
        row.appendChild(createCell(packet.destination_ip));
        row.appendChild(createCell(packet.source_port));
        row.appendChild(createCell(packet.destination_port));
        row.appendChild(createCell(packet.flags, "flag-badge"));

        trafficTable.appendChild(row);
    });
}


function updatePortDistribution(packets) {

    portDistribution.replaceChildren();

    if (!packets || packets.length === 0) {

        const message = document.createElement("p");
        message.className = "empty-state";
        message.textContent = "No traffic data available.";

        portDistribution.appendChild(message);
        return;
    }

    const counts = {};

    packets.forEach(packet => {

        const port = packet.destination_port;

        counts[port] = (counts[port] || 0) + 1;
    });

    const sortedPorts = Object.entries(counts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6);

    const maximum = sortedPorts[0][1];

    sortedPorts.forEach(([port, count]) => {

        const row = document.createElement("div");
        row.className = "port-row";

        const info = document.createElement("div");
        info.className = "port-info";

        const portName = document.createElement("span");
        portName.textContent = `Port ${port}`;

        const countLabel = document.createElement("span");
        countLabel.textContent = count;

        info.append(portName, countLabel);

        const bar = document.createElement("div");
        bar.className = "port-bar";

        const fill = document.createElement("div");
        fill.className = "port-fill";
        fill.style.width = `${(count / maximum) * 100}%`;

        bar.appendChild(fill);
        row.append(info, bar);

        portDistribution.appendChild(row);
    });
}


function updateAlerts(alerts) {

    alertList.replaceChildren();

    if (!alerts || alerts.length === 0) {

        const message = document.createElement("div");
        message.className = "empty-state";
        message.textContent = "No security alerts detected.";

        alertList.appendChild(message);
        return;
    }

    alerts.forEach(alert => {

        const item = document.createElement("div");

        item.className = "alert-item";

        if (alert.type === "REPEATED_CONNECTION_ATTEMPTS") {
            item.classList.add("repeated");
        }

        const title = document.createElement("div");
        title.className = "alert-title";

        title.textContent = alert.type === "PORT_SCAN"
            ? "PORT SCAN DETECTED"
            : "REPEATED CONNECTION ATTEMPTS";

        const details = document.createElement("div");
        details.className = "alert-details";

        if (alert.type === "PORT_SCAN") {

            details.textContent =
                `Source: ${alert.source_ip} | Target: ${alert.destination_ip} | ` +
                `Unique ports: ${alert.unique_ports} | Window: ${alert.time_window}s`;

        } else {

            details.textContent =
                `Source: ${alert.source_ip} | Target: ${alert.destination_ip} | ` +
                `Destination port: ${alert.destination_port} | ` +
                `Attempts: ${alert.attempt_count} | Window: ${alert.time_window}s`;
        }

        const time = document.createElement("div");
        time.className = "alert-time";
        time.textContent = `Detected: ${alert.timestamp || "Time unavailable"}`;

        item.append(title, details, time);

        alertList.appendChild(item);
    });
}


async function refreshDashboard() {

    try {

        const response = await fetch("/api/data", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Dashboard API request failed.");
        }

        const data = await response.json();

        totalPackets.textContent = data.total_packets ?? 0;
        totalAlerts.textContent = data.total_alerts ?? 0;

        updateStatus(data.monitoring_status);

        updateTraffic(data.recent_packets);
        updatePortDistribution(data.recent_packets);
        updateAlerts(data.recent_alerts);

    } catch (error) {

        monitorMessage.textContent =
            "Cannot connect to the dashboard backend.";

        console.error("Dashboard error:", error);
    }
}


startBtn.addEventListener("click", async () => {

    setLoading(startBtn, true);

    try {

        const response = await fetch("/api/start", {
            method: "POST"
        });

        const result = await response.json();

        showToast(result.message);

        await refreshDashboard();

    } catch (error) {

        showToast("Unable to start monitoring.");
        console.error(error);

    } finally {

        setLoading(startBtn, false);
    }
});


stopBtn.addEventListener("click", async () => {

    setLoading(stopBtn, true);

    try {

        const response = await fetch("/api/stop", {
            method: "POST"
        });

        const result = await response.json();

        showToast(result.message);

        await refreshDashboard();

    } catch (error) {

        showToast("Unable to stop monitoring.");
        console.error(error);

    } finally {

        setLoading(stopBtn, false);
    }
});


// Refresh dashboard every 2 seconds
refreshDashboard();
setInterval(refreshDashboard, 2000);
