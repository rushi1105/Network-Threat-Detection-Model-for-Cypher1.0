from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd

packets = rdpcap("data/normal_traffic_2.pcap")

data = []

for packet in packets:
    packet_size = 0
    src_ip = None
    dst_ip = None
    protocol = None
    src_port = None
    dst_port = None
    tcp_flags = None

    if IP in packet:
        packet_size = len(packet)
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            tcp_flags = str(packet[TCP].flags)

        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        data.append({
            "packet_size": packet_size,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "tcp_flags": tcp_flags
        })

df = pd.DataFrame(data)

print(df.head())

df.to_csv("data/processed_packets_2.csv", index=False)

print("\nFeatures extracted and saved.")