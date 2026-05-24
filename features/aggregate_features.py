from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd
from collections import Counter

packets = rdpcap("data/normal_traffic_2.pcap")

window_size = 100
aggregated_data = []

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

    avg_packet_size = sum(packet_sizes) / len(packet_sizes) if packet_sizes else 0

    aggregated_data.append({
        "packet_count": packet_count,
        "avg_packet_size": avg_packet_size,
        "tcp_count": tcp_count,
        "udp_count": udp_count,
        "unique_ips": len(unique_ips),
        "syn_count": syn_count
    })

df = pd.DataFrame(aggregated_data)

print(df.head())

df.to_csv("data/aggregated_features_2.csv", index=False)

print("\nAggregated features saved.")