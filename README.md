# Network Intrusion Detection and Alerting System

A Python-based Network Intrusion Detection System (IDS) that monitors TCP network traffic, analyzes packets, identifies suspicious activity and generates security alerts through a Flask-based web dashboard.

## Project Overview

This project demonstrates basic network monitoring and intrusion detection using packet analysis and rule-based detection techniques.

It currently supports monitoring TCP traffic on the local loopback interface and identifying selected suspicious patterns in a controlled testing environment.

## Dashboard Preview

### Security Dashboard
![Security Dashboard](Network_IDS_Project/screenshots/Dashboard.png)

### Live Network Traffic
![Network Traffic](Network_IDS_Project/screenshots/Network%20Traffic%20page.png)

### Security Alerts
![Security Alerts](Network_IDS_Project/screenshots/Security%20ALERTS%20page.png)

## Features

- Live TCP packet capture using Scapy.
- Packet analysis to extract source IP, destination IP, ports and TCP flags.
- Port scan detection based on multiple destination ports within a time window.
- Repeated connection attempt detection using unique source ports.
- Security alerts displayed on a web dashboard.
- Alert logging for later review.
- Start and stop monitoring through the dashboard.

## Technologies Used

- Python
- Scapy
- Flask
- Npcap
- HTML, CSS and JavaScript
- TCP/IP

## Project Structure

```text
Network_IDS_Project/
├── alert_manager.py
├── dashboard.py
├── dashboard_data.py
├── detection_engine.py
├── packet_analyzer.py
├── packet_capture.py
├── requirements.txt
├── templates/
│   └── index.html
└── static/
    ├── script.js
    └── style.css
```

## Detection Techniques

### 1. Port Scan Detection

Identifies a source attempting to connect to multiple unique destination ports on the same target within a configured time window.

### 2. Repeated Connection Attempt Detection

Identifies repeated initial TCP SYN connection attempts to the same destination IP and destination port, based on unique source ports within a configured time window.

## Installation and Setup

1. Install Python.
2. Install Npcap on Windows.
3. Clone or download this repository.
4. Open a terminal in the project directory.
5. Install the Python dependencies:

```bash
pip install -r requirements.txt
```

6. Run the dashboard:

```bash
python dashboard.py
```

7. Open the following address in your browser:

```text
http://127.0.0.1:5000
```

Run with the required permissions for packet capture.

## Testing

The detection logic was tested in a controlled local environment using generated TCP connections and Nmap scans against localhost.

## Current Limitations

- Currently monitors TCP traffic only.
- Packet capture is configured for the Windows loopback interface.
- Detection is rule-based and may produce false positives.
- This is an educational prototype, not a production-grade IDS.

## Learning Outcomes

- Practical packet capture and analysis.
- Understanding TCP flags and connection attempts.
- Implementing basic intrusion detection rules.
- Building a Flask dashboard for security monitoring.
- Testing network detection logic in a controlled environment.

## Disclaimer

This project is intended for educational purposes and authorized lab testing only.
