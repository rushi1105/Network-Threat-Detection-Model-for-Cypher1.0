# pyrefly: ignore [missing-import]
from scapy.all import sniff, wrpcap

packets = []

def packet_callback(packet):
    print(packet.summary())
    packets.append(packet)

print("Capturing packets...")

sniff(prn=packet_callback, timeout=60)

wrpcap("data/attack_traffic_3.pcap", packets)

print(f"Saved {len(packets)} packets.")