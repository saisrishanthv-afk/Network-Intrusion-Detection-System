
from scapy.all import IP, TCP

from packet_analyzer import analyze_packet
from detection_engine import detect_port_scan
from alert_manager import generate_alert


# ==========================================
# TEST PACKET PROCESSING
# ==========================================

def process_test_packet(packet):

    packet_info = analyze_packet(packet)

    if packet_info is None:
        return None

    return detect_port_scan(packet_info)


# ==========================================
# TEST 1: NORMAL TRAFFIC
# ==========================================

print("\n========== NORMAL TRAFFIC TEST ==========")

for port in [80, 443, 8080]:

    packet = (
        IP(src="192.0.2.10", dst="192.0.2.1")
        / TCP(sport=55000, dport=port, flags="S")
    )

    alert = process_test_packet(packet)

    print("Destination port:", port, "| Alert:", alert)


# ==========================================
# TEST 2: SUSPICIOUS TRAFFIC
# ==========================================

print("\n========== PORT SCAN TEST ==========")

for port in range(1000, 1010):

    packet = (
        IP(src="192.0.2.20", dst="192.0.2.1")
        / TCP(sport=55001, dport=port, flags="S")
    )

    alert = process_test_packet(packet)

    print("Destination port:", port, "| Alert:", alert)

    if alert is not None:

        print("\nPORT SCAN DETECTED!")

        generate_alert(alert)


print("\n========== TEST COMPLETED ==========")
