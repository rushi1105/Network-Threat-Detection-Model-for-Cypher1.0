from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd
import joblib

model = joblib.load("ml/threat_classifier.pkl")

packet_buffer = []

WINDOW_SIZE = 25

def extract_features(window):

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

    return pd.DataFrame([{
        "packet_count": len(window),
        "avg_packet_size": avg_packet_size,
        "tcp_count": tcp_count,
        "udp_count": udp_count,
        "unique_ips": len(unique_ips),
        "syn_count": syn_count
    }])

def process_packet(packet):

    global packet_buffer

    packet_buffer.append(packet)

    if len(packet_buffer) >= WINDOW_SIZE:

        features = extract_features(packet_buffer)

        prediction = model.predict(features)[0]

        if prediction == "attack":
            print("\n⚠ THREAT DETECTED ⚠")
            print(features)
            print("-" * 50)

        else:
            print("Normal traffic...")

        packet_buffer = []

print("Starting live threat detection...\n")

sniff(prn=process_packet, store=False)