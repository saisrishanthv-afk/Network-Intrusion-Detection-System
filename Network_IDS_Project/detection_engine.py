
from collections import defaultdict, deque
from threading import Lock
import time


# Detection configuration
PORT_SCAN_THRESHOLD = 10
TIME_WINDOW = 10

REPEATED_ATTEMPT_THRESHOLD = 10
ATTEMPT_TIME_WINDOW = 10


# Tracking structures
port_tracker = defaultdict(deque)
connection_tracker = defaultdict(deque)

alerted_targets = set()
alerted_connections = set()

tracker_lock = Lock()


def detect_port_scan(packet_info):

    source_ip = packet_info["source_ip"]
    destination_ip = packet_info["destination_ip"]
    destination_port = packet_info["destination_port"]
    flags = packet_info["flags"]

    # Only inspect initial TCP SYN packets
    if "S" not in flags or "A" in flags:
        return None

    current_time = time.time()
    tracker_key = (source_ip, destination_ip)

    with tracker_lock:

        tracker = port_tracker[tracker_key]

        while (
            tracker
            and current_time - tracker[0][0] > TIME_WINDOW
        ):
            tracker.popleft()

        if not tracker:
            alerted_targets.discard(tracker_key)

        tracker.append((current_time, destination_port))

        unique_ports = {
            port for timestamp, port in tracker
        }

        if (
            len(unique_ports) >= PORT_SCAN_THRESHOLD
            and tracker_key not in alerted_targets
        ):

            alerted_targets.add(tracker_key)

            return {
                "type": "PORT_SCAN",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "unique_ports": len(unique_ports),
                "time_window": TIME_WINDOW
            }

    return None


def detect_repeated_connection_attempts(packet_info):

    source_ip = packet_info["source_ip"]
    destination_ip = packet_info["destination_ip"]
    source_port = packet_info["source_port"]
    destination_port = packet_info["destination_port"]
    flags = packet_info["flags"]

    # Only inspect initial TCP SYN packets
    if "S" not in flags or "A" in flags:
        return None

    current_time = time.time()

    tracker_key = (
        source_ip,
        destination_ip,
        destination_port
    )

    with tracker_lock:

        tracker = connection_tracker[tracker_key]

        while (
            tracker
            and current_time - tracker[0][0] > ATTEMPT_TIME_WINDOW
        ):
            tracker.popleft()

        if not tracker:
            alerted_connections.discard(tracker_key)

        # Store timestamp and source port
        tracker.append((current_time, source_port))

        # Count unique source ports
        unique_connections = {
            port for timestamp, port in tracker
        }

        attempt_count = len(unique_connections)

        if (
            attempt_count >= REPEATED_ATTEMPT_THRESHOLD
            and tracker_key not in alerted_connections
        ):

            alerted_connections.add(tracker_key)

            return {
                "type": "REPEATED_CONNECTION_ATTEMPTS",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "attempt_count": attempt_count,
                "time_window": ATTEMPT_TIME_WINDOW
            }

    return None
