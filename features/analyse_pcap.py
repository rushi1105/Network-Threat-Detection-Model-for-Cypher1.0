from scapy.all import rdpcap

packets = rdpcap("data/normal_traffic_1.pcap")

print(f"Total packets loaded: {len(packets)}")

print("\nFirst 10 packets:\n")

for i, packet in enumerate(packets[:10]):
    print(f"Packet {i+1}:")
    print(packet.summary())
    print("-" * 50)