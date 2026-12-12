
from scapy.all import IP, TCP


def analyze_packet(packet):

    if IP not in packet:
        return None

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    if TCP not in packet:
        return None

    source_port = packet[TCP].sport
    destination_port = packet[TCP].dport
    flags = packet[TCP].flags

    packet_info = {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "flags": str(flags)
    }

    return packet_info
