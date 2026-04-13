from scapy.all import sniff, IP, TCP, UDP
import pandas as pd
from datetime import datetime
import threading
import collections

class NetSniffer:
    def __init__(self):
        self.packet_history = collections.deque(maxlen=1000)
        self.stats = {
            "total_packets": 0,
            "protocols": collections.Counter(),
            "top_ips": collections.Counter()
        }
        self.running = False

    def packet_callback(self, pkt):
        if IP in pkt:
            self.stats["total_packets"] += 1
            src = pkt[IP].src
            dst = pkt[IP].dst
            proto = pkt[IP].proto
            size = len(pkt)
            
            # Map protocols
            proto_name = "OTHER"
            if proto == 6: proto_name = "TCP"
            elif proto == 17: proto_name = "UDP"
            elif proto == 1: proto_name = "ICMP"
            
            self.stats["protocols"][proto_name] += 1
            self.stats["top_ips"][src] += 1
            
            self.packet_history.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "src": src,
                "dst": dst,
                "proto": proto_name,
                "size": size
            })

    def start(self):
        self.running = True
        self.sniff_thread = threading.Thread(target=self._run_sniff)
        self.sniff_thread.daemon = True
        self.sniff_thread.start()

    def _run_sniff(self):
        sniff(prn=self.packet_callback, store=0)

    def get_data(self):
        return pd.DataFrame(list(self.packet_history))

    def get_stats(self):
        return self.stats
