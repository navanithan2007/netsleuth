from collections import Counter
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP

def analyze_packets(packets):

    stats = {
        "Total": len(packets),
        "TCP": 0,
        "UDP": 0,
        "ICMP": 0,
        "ARP": 0,
        "Other": 0
    }

    src_ips = Counter()
    dst_ips = Counter()

    for pkt in packets:

        if IP in pkt:
            src_ips[pkt[IP].src] += 1
            dst_ips[pkt[IP].dst] += 1

        if TCP in pkt:
            stats["TCP"] += 1

        elif UDP in pkt:
            stats["UDP"] += 1

        elif ICMP in pkt:
            stats["ICMP"] += 1

        elif ARP in pkt:
            stats["ARP"] += 1

        else:
            stats["Other"] += 1

    return stats, src_ips, dst_ips
