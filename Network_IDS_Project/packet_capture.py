
from scapy.all import sniff
from threading import Thread, Event, Lock

from packet_analyzer import analyze_packet

from detection_engine import (
    detect_port_scan,
    detect_repeated_connection_attempts
)

from alert_manager import generate_alert

from dashboard_data import (
    add_packet,
    set_monitoring_status
)


# Network interface configuration
INTERFACES = {
    "Loopback": r"\Device\NPF_Loopback"
}


# Capture control
capture_stop_event = Event()
monitoring_lock = Lock()

capture_threads = []


def process_packet(packet, interface_name):

    packet_info = analyze_packet(packet)

    if packet_info is None:
        return

    # Send packet information to dashboard
    add_packet(packet_info)

    flags = packet_info["flags"]

    # Display initial SYN packets
    if "S" in flags and "A" not in flags:

        print("\n---------- INITIAL SYN PACKET ----------")
        print("Interface:", interface_name)
        print("Source IP:", packet_info["source_ip"])
        print("Destination IP:", packet_info["destination_ip"])
        print("Source Port:", packet_info["source_port"])
        print("Destination Port:", packet_info["destination_port"])
        print("TCP Flags:", flags)

    # Detection Rule 1: Port Scan
    port_scan_alert = detect_port_scan(packet_info)

    if port_scan_alert is not None:

        print("\n[DETECTION] Port scan detected!")
        generate_alert(port_scan_alert)

    # Detection Rule 2: Repeated Connection Attempts
    repeated_attempt_alert = (
        detect_repeated_connection_attempts(packet_info)
    )

    if repeated_attempt_alert is not None:

        print("\n[DETECTION] Repeated connection attempts detected!")
        generate_alert(repeated_attempt_alert)


def start_capture(interface_name, interface):

    print("[STARTED] Capturing on:", interface_name)

    try:

        while not capture_stop_event.is_set():

            sniff(
                iface=interface,
                filter="tcp",
                prn=lambda packet: process_packet(
                    packet,
                    interface_name
                ),
                store=False,
                timeout=1
            )

    except Exception as error:

        print("[CAPTURE ERROR]", interface_name, ":", error)


def start_monitoring():

    global capture_threads

    with monitoring_lock:

        if any(thread.is_alive() for thread in capture_threads):
            return False

        capture_stop_event.clear()
        capture_threads = []

        set_monitoring_status("RUNNING")

        for name, interface in INTERFACES.items():

            thread = Thread(
                target=start_capture,
                args=(name, interface),
                daemon=True
            )

            thread.start()
            capture_threads.append(thread)

        print("[IDS] Monitoring started.")

        return True


def stop_monitoring():

    global capture_threads

    with monitoring_lock:

        if not any(thread.is_alive() for thread in capture_threads):

            set_monitoring_status("STOPPED")
            return False

        capture_stop_event.set()

    for thread in capture_threads:
        thread.join(timeout=3)

    with monitoring_lock:

        capture_threads = []
        set_monitoring_status("STOPPED")

    print("[IDS] Monitoring stopped.")

    return True


if __name__ == "__main__":

    print("========================================")
    print("     NETWORK INTRUSION DETECTION")
    print("========================================")

    print("Port scan threshold: 10")
    print("Port scan window: 10 seconds")
    print("Repeated attempt threshold: 10")
    print("Repeated attempt window: 10 seconds")

    start_monitoring()

    try:

        while True:
            capture_stop_event.wait(1)

    except KeyboardInterrupt:

        print("\nStopping Network IDS...")
        stop_monitoring()
