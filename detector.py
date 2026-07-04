from collections import defaultdict
from scapy.layers.inet import IP, TCP, ICMP

def detect_suspicious(packets):

    alerts = []

    port_scan = defaultdict(set)
    icmp_counter = defaultdict(int)

    for pkt in packets:

        if IP in pkt:

            src = pkt[IP].src

            if TCP in pkt:

                port_scan[src].add(pkt[TCP].dport)

            if ICMP in pkt:

                icmp_counter[src] += 1

    for ip, ports in port_scan.items():

        if len(ports) > 10:
            alerts.append(f"Possible Port Scan detected from {ip}")

    for ip, count in icmp_counter.items():

        if count > 10:
            alerts.append(f"Possible ICMP Flood detected from {ip}")

    return alerts
