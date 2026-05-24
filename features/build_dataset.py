from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd
import os

files = [
    ("data/normal_traffic_1.pcap", "normal"),
    ("data/normal_traffic_2.pcap", "normal"),
    ("data/attack_traffic_1.pcap", "attack"),
    ("data/attack_traffic_2.pcap", "attack"),
    ("data/attack_traffic_3.pcap", "attack")
]

window_size = 25
all_data = []

for file_path, label in files:

    print(f"Processing {file_path}...")

    packets = rdpcap(file_path)

    for i in range(0, len(packets), window_size):

        window = packets[i:i + window_size]

        packet_count = len(window)

        packet_sizes = []
        tcp_count = 0
        udp_count = 0
        unique_ips = set()
        syn_count = 0

        for packet in window:

            if IP in packet:

                packet_sizes.append(len(packet))

                unique_ips.add(packet[IP].src)
                unique_ips.add(packet[IP].dst)

                if TCP in packet:

                    tcp_count += 1

                    flags = str(packet[TCP].flags)

                    if 'S' in flags:
                        syn_count += 1

                elif UDP in packet:

                    udp_count += 1

        avg_packet_size = (
            sum(packet_sizes) / len(packet_sizes)
            if packet_sizes else 0
        )

        all_data.append({
            "packet_count": packet_count,
            "avg_packet_size": avg_packet_size,
            "tcp_count": tcp_count,
            "udp_count": udp_count,
            "unique_ips": len(unique_ips),
            "syn_count": syn_count,
            "label": label
        })

df = pd.DataFrame(all_data)

print(df.head())

df.to_csv("data/final_dataset.csv", index=False)

print("\nFinal dataset created.")