from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

def packet_callback(packet):
    time = datetime.now().strftime("%H:%M:%S")
    
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        if TCP in packet:
            print(f"[{time}] TCP | {src_ip} -> {dst_ip} | Port: {packet[TCP].dport}")
        
        elif UDP in packet:
            print(f"[{time}] UDP | {src_ip} -> {dst_ip} | Port: {packet[UDP].dport}")
        
        elif ICMP in packet:
            print(f"[{time}] ICMP | {src_ip} -> {dst_ip}")

print("=== Network Sniffer Started ===")
print("Capturing packets... Press Ctrl+C to stop\n")

sniff(prn=packet_callback, count=20)

print("\n=== Capture Complete ===")