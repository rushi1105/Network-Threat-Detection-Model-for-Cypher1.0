from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd
import numpy as np

# ── change this to whichever pcap you're processing ──────────────────────────
packets = rdpcap("data/attack_traffic_3.pcap")

window_size = 25   
aggregated_data = []

for i in range(0, len(packets), window_size):

    window = packets[i:i + window_size]

    packet_count = len(window)

    packet_sizes = []
    tcp_count    = 0
    udp_count    = 0
    unique_ips   = set()
    unique_ports = set()
    syn_count    = 0
    timestamps   = []

    for packet in window:

        if IP in packet:

            size = len(packet)
            packet_sizes.append(size)

            unique_ips.add(packet[IP].src)
            unique_ips.add(packet[IP].dst)

            # capture timestamp for inter-arrival time
            timestamps.append(float(packet.time))

            if TCP in packet:
                tcp_count += 1
                flags = str(packet[TCP].flags)
                if 'S' in flags:
                    syn_count += 1
                unique_ports.add(packet[TCP].dport)   # Phase 2

            elif UDP in packet:
                udp_count += 1
                unique_ports.add(packet[UDP].dport)   # Phase 2

    if not packet_sizes:
        continue   # skip empty windows

    # ── original 6 features ───────────────────────────────────────────────────
    avg_packet_size = sum(packet_sizes) / len(packet_sizes)

    # ── Phase 2 additions ─────────────────────────────────────────────────────
    pc              = max(packet_count, 1)
    tcp_ratio       = round(tcp_count / pc, 4)
    syn_ratio       = round(syn_count / pc, 4)
    packet_size_std = round(float(np.std(packet_sizes)), 4) if len(packet_sizes) > 1 else 0.0

    if len(timestamps) > 1:
        timestamps.sort()
        interarrivals         = [timestamps[j+1] - timestamps[j] for j in range(len(timestamps)-1)]
        avg_interarrival_time = round(float(np.mean(interarrivals)), 6)
    else:
        avg_interarrival_time = 0.0

    # ── append row ────────────────────────────────────────────────────────────
    aggregated_data.append({
        "packet_count":          packet_count,
        "avg_packet_size":       round(avg_packet_size, 4),
        "tcp_count":             tcp_count,
        "udp_count":             udp_count,
        "unique_ips":            len(unique_ips),
        "syn_count":             syn_count,
        # Phase 2
        "tcp_ratio":             tcp_ratio,
        "syn_ratio":             syn_ratio,
        "packet_size_std":       packet_size_std,
        "avg_interarrival_time": avg_interarrival_time,
        "unique_ports":          len(unique_ports),
    })

df = pd.DataFrame(aggregated_data)

print(df.head())
print(f"\nWindows extracted: {len(df)}")

df.to_csv("data/aggregated_features_5.csv", index=False)
print("Aggregated features saved.")