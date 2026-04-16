from scapy.all import sniff
import pandas as pd
from collections import Counter

data_list = []

# ---------------------------
# Packet Capture Function
# ---------------------------
def process_packet(packet):
    if packet.haslayer("IP"):
        protocol = "OTHER"
        dst_port = 0

        if packet.haslayer("TCP"):
            protocol = "TCP"
            dst_port = packet["TCP"].dport
        elif packet.haslayer("UDP"):
            protocol = "UDP"
            dst_port = packet["UDP"].dport

        data_list.append({
            "src_ip": packet["IP"].src,
            "dst_ip": packet["IP"].dst,
            "length": len(packet),
            "protocol": protocol,
            "dst_port": dst_port
        })

# ---------------------------
# Step 1: Capture Packets
# ---------------------------
sniff(prn=process_packet, count=50)

# ---------------------------
# Step 2: Save to CSV
# ---------------------------
df = pd.DataFrame(data_list)
df.to_csv("traffic.csv", index=False)

print("\n✅ Data saved to traffic.csv")

# ---------------------------
# Step 3: DDoS Detection
# ---------------------------
ips = [d["src_ip"] for d in data_list]
count = Counter(ips)

print("\n--- DDoS Detection ---")
for ip, c in count.items():
    if c > 20:
        print(f"⚠️ Possible DDoS attack from {ip} ({c} packets)")

# ---------------------------
# Step 4: Port Scan Detection
# ---------------------------
print("\n--- Port Scan Detection ---")

ip_ports = {}

for d in data_list:
    ip = d["src_ip"]
    port = d["dst_port"]

    if port is not None:
        if ip not in ip_ports:
            ip_ports[ip] = set()
        ip_ports[ip].add(port)

for ip, ports in ip_ports.items():
    if len(ports) > 10:
        print(f" Possible Port Scan from {ip} ({len(ports)} ports)")