
import os
from datetime import datetime

from dashboard_data import add_alert


LOG_DIRECTORY = "logs"
LOG_FILE = os.path.join(LOG_DIRECTORY, "ids_alerts.log")


def generate_alert(alert):

    os.makedirs(LOG_DIRECTORY, exist_ok=True)

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    alert_type = alert["type"]

    if alert_type == "PORT_SCAN":

        details = (
            f"Unique Ports: {alert['unique_ports']} | "
            f"Time Window: {alert['time_window']} seconds"
        )

    elif alert_type == "REPEATED_CONNECTION_ATTEMPTS":

        details = (
            f"Destination Port: {alert['destination_port']} | "
            f"Attempt Count: {alert['attempt_count']} | "
            f"Time Window: {alert['time_window']} seconds"
        )

    else:
        details = "Additional alert details unavailable"

    message = (
        f"[{timestamp}] "
        f"ALERT TYPE: {alert_type} | "
        f"Source IP: {alert['source_ip']} | "
        f"Target IP: {alert['destination_ip']} | "
        f"{details}"
    )

    # Display alert in terminal
    print("\n" + "=" * 60)
    print("!!! NETWORK SECURITY ALERT !!!")
    print(message)
    print("=" * 60)

    # Save alert to log file
    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(message + "\n")

    # Send alert to web dashboard
    dashboard_alert = alert.copy()
    dashboard_alert["timestamp"] = timestamp
    dashboard_alert["message"] = message

    add_alert(dashboard_alert)

    print("[LOGGED] Alert saved to:", LOG_FILE)
    print("[DASHBOARD] Security alert updated successfully.")
