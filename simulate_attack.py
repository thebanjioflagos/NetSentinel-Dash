import time
from scapy.all import IP, TCP, send
import random

def simulate_attack():
    target_ip = "127.0.0.1"
    print("=" * 60)
    print("NETSENTINEL ADVERSARY SIMULATOR")
    print("Target: localhost (Loopback)")
    print("=" * 60)
    
    while True:
        mode = input("\nSelect Attack Vector:\n1. Vertical Port Scan\n2. DoS Flood (Simulation)\n3. Exit\nChoice: ")
        
        if mode == '1':
            print("[*] Launching Port Scan against sensitive services...")
            for port in [21, 22, 23, 445, 3389, 8080]:
                pkt = IP(dst=target_ip)/TCP(dport=port, flags="S")
                send(pkt, verbose=0)
                print(f"    - Scanned port {port}")
                time.sleep(0.5)
        
        elif mode == '2':
            print("[*] Initiating high-velocity packet flood...")
            for _ in range(200):
                pkt = IP(dst=target_ip)/UDP(dport=random.randint(40000, 60000))
                send(pkt, verbose=0)
            print("[+] Flood complete. Check Dashboard for CRITICAL alerts.")
            
        elif mode == '3':
            break

if __name__ == "__main__":
    simulate_attack()
