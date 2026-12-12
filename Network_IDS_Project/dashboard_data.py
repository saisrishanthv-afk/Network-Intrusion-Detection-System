
from collections import deque
from threading import Lock

# Shared dashboard data
dashboard_lock = Lock()

total_packets = 0
total_alerts = 0

recent_packets = deque(maxlen=100)
recent_alerts = deque(maxlen=100)

monitoring_status = "STOPPED"


def add_packet(packet_info):

    global total_packets

    with dashboard_lock:

        total_packets += 1

        recent_packets.append({
            "source_ip": packet_info["source_ip"],
            "destination_ip": packet_info["destination_ip"],
            "source_port": packet_info["source_port"],
            "destination_port": packet_info["destination_port"],
            "flags": packet_info["flags"]
        })


def add_alert(alert):

    global total_alerts

    with dashboard_lock:

        total_alerts += 1

        recent_alerts.append(alert.copy())


def set_monitoring_status(status):

    global monitoring_status

    with dashboard_lock:
        monitoring_status = status


def get_dashboard_data():

    with dashboard_lock:

        return {
            "total_packets": total_packets,
            "total_alerts": total_alerts,
            "monitoring_status": monitoring_status,
            "recent_packets": list(reversed(recent_packets)),
            "recent_alerts": list(reversed(recent_alerts))
        }
