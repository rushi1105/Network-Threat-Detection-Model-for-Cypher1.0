from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd
import joblib
import json
import numpy as np

model = joblib.load("ml/threat_classifier.pkl")

packet_buffer = []

WINDOW_SIZE = 25

def extract_features(window):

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

            timestamps.append(float(packet.time))

            if TCP in packet:

                tcp_count += 1

                flags = str(packet[TCP].flags)

                if 'S' in flags:
                    syn_count += 1

                unique_ports.add(packet[TCP].dport)

            elif UDP in packet:

                udp_count += 1

                unique_ports.add(packet[UDP].dport)

    packet_count = len(window)

    avg_packet_size = (
        np.mean(packet_sizes)
        if packet_sizes
        else 0
    )

    tcp_ratio = (
        tcp_count / packet_count
        if packet_count > 0
        else 0
    )

    syn_ratio = (
        syn_count / packet_count
        if packet_count > 0
        else 0
    )

    packet_size_std = (
        np.std(packet_sizes)
        if len(packet_sizes) > 1
        else 0
    )

    if len(timestamps) > 1:

        timestamps.sort()

        interarrivals = [
            timestamps[i+1] - timestamps[i]
            for i in range(len(timestamps)-1)
        ]

        avg_interarrival_time = np.mean(interarrivals)

    else:
        avg_interarrival_time = 0

    return pd.DataFrame([{

        # Original
        "packet_count": packet_count,
        "avg_packet_size": avg_packet_size,
        "tcp_count": tcp_count,
        "udp_count": udp_count,
        "unique_ips": len(unique_ips),
        "syn_count": syn_count,

        # Phase 2
        "tcp_ratio": tcp_ratio,
        "syn_ratio": syn_ratio,
        "packet_size_std": packet_size_std,
        "avg_interarrival_time": avg_interarrival_time,
        "unique_ports": len(unique_ports)
    }])

def process_packet(packet):

    global packet_buffer

    packet_buffer.append(packet)

    if len(packet_buffer) >= WINDOW_SIZE:

        features = extract_features(packet_buffer)

        prediction_proba = model.predict_proba(features)[0]

        attack_probability = prediction_proba[1]

        if attack_probability > 0.80:
            prediction = "attack"
        else:
            prediction = "normal"

        if attack_probability > 0.80:
            print("\n⚠ POTIENTIAL THREAT DETECTED ⚠")
            print(f"Threat Confidence: {attack_probability:.2f}%")
            print(features)
            print("-" * 50)

        else:
            print("Normal traffic...")

        live_data = {
            "packet_count": int(features["packet_count"][0]),
            "avg_packet_size": float(features["avg_packet_size"][0]),
            "tcp_count": int(features["tcp_count"][0]),
            "udp_count": int(features["udp_count"][0]),
            "unique_ips": int(features["unique_ips"][0]),
            "syn_count": int(features["syn_count"][0]),
            "prediction": prediction
        }

        with open("live/live_data.json", "w") as f:
            json.dump(live_data, f)

        packet_buffer = []

print("Starting live threat detection...\n")

sniff(prn=process_packet, store=False)