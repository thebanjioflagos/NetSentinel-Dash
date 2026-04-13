# NetSentinel: Real-Time Network Security Dashboard

## Technical Overview
Built a SOC-style monitoring platform that captures live network traffic using Scapy and visualizes protocol distribution and anomaly alerts in a custom Dash interface.

## Attack-Detection-Response Narrative
- **Attack**: Adversary performs a vertical port scan or high-frequency flood against the local network.
- **Detection**: NetSentinel sniffer records a surge in ICMP/TCP packets and flags the source IP when thresholds exceed 50 packets/sec.
- **Response**: Dashboard displays a red security alert for the analyst to investigate the source IP and implement firewall blocks.

## Metrics
- **Ingestion**: Real-time packet capture (0.1s latency).
- **Visibility**: Protocol breakdown (TCP/UDP/ICMP/DNS).
- **Scalability**: Thread-safe sniffer backend handling 1000+ pps.

## Requirements
- `scapy`
- `dash`
- `pandas`
- `plotly`

## Quick Start (Requires Admin/Sudo for raw packet capture)
```bash
python app.py
```
