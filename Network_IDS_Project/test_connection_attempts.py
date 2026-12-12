
from detection_engine import detect_repeated_connection_attempts


print("\n========== NORMAL CONNECTION TEST ==========")

for attempt in range(1, 4):

    packet_info = {
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.1",
        "destination_port": 80,
        "flags": "S"
    }

    alert = detect_repeated_connection_attempts(packet_info)

    print("Attempt:", attempt, "| Alert:", alert)


print("\n========== REPEATED CONNECTION TEST ==========")

for attempt in range(1, 11):

    packet_info = {
        "source_ip": "192.0.2.20",
        "destination_ip": "192.0.2.1",
        "destination_port": 80,
        "flags": "S"
    }

    alert = detect_repeated_connection_attempts(packet_info)

    print("Attempt:", attempt, "| Alert:", alert)

    if alert is not None:
        print("\nREPEATED CONNECTION ATTEMPTS DETECTED!")


print("\n========== TEST COMPLETED ==========")
