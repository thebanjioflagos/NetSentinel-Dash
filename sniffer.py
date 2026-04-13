from scapy.all import sniff, IP, TCP, UDP
import pandas as pd
from datetime import datetime
import threading
import collections
import json
import os

class NetSniffer:
    def __init__(self, log_file="alerts.json"):
        self.packet_history = collections.deque(maxlen=2000)
        self.stats = {
            "total_packets": 0,
            "protocols": collections.Counter(),
            "top_ips": collections.Counter(),
            "timeline": collections.Counter()
        }
        self.alerts = collections.deque(maxlen=50)
        self.log_file = log_file
        self.running = False
        
        # Threat Detection Thresholds
        self.FLOW_THRESHOLD = 100 # packets per 5s from single IP
        self.flow_monitor = collections.Counter()
        self.last_flow_clear = datetime.now()

    def log_alert(self, msg, severity="HIGH"):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alert = {"timestamp": timestamp, "message": msg, "severity": severity}
        self.alerts.appendleft(alert)
        
        # Persistent Logging
        with open(self.log_file, "a") as f:
            f.write(json.dumps(alert) + "\n")

    def packet_callback(self, pkt):
        if IP in pkt:
            self.stats["total_packets"] += 1
            src = pkt[IP].src
            proto = pkt[IP].proto
            
            # Map protocols
            proto_name = "OTHER"
            if proto == 6: proto_name = "TCP"
            elif proto == 17: proto_name = "UDP"
            elif proto == 1: proto_name = "ICMP"
            
            self.stats["protocols"][proto_name] += 1
            self.stats["top_ips"][src] += 1
            time_bin = datetime.now().strftime("%H:%M:%S")
            self.stats["timeline"][time_bin] += 1
            
            # Anomaly Detection Logic
            self.flow_monitor[src] += 1
            if self.flow_monitor[src] > self.FLOW_THRESHOLD:
                self.log_alert(f"Potential DoS Activity detected from {src}", "CRITICAL")
                self.flow_monitor[src] = -500 # Cool down to avoid alert spam
            
            # Simplified Port Scan Detection
            if TCP in pkt and pkt[TCP].dport in [22, 23, 3389, 445]:
                self.log_alert(f"Sensitive Port Access Attempt: Port {pkt[TCP].dport} from {src}", "MEDIUM")

            self.packet_history.append({
                "time": time_bin,
                "src": src,
                "dst": pkt[IP].dst,
                "proto": proto_name,
                "size": len(pkt)
            })

    def start(self):
        # Clear log if exists for fresh demo
        if os.path.exists(self.log_file): os.remove(self.log_file)
        
        self.running = True
        self.sniff_thread = threading.Thread(target=self._run_sniff)
        self.sniff_thread.daemon = True
        self.sniff_thread.start()

    def _run_sniff(self):
        print(f"[*] Sniffer active on all interfaces...")
        sniff(prn=self.packet_callback, store=0)

    def get_data(self):
        return pd.DataFrame(list(self.packet_history))

    def get_stats(self):
        return self.stats, list(self.alerts)
