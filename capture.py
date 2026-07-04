from scapy.all import sniff, wrpcap
from rich.console import Console

console = Console()

def capture_packets(count=20):
    console.print(f"[cyan][*][/cyan] Capturing {count} packets...")

    packets = sniff(count=count)

    wrpcap("captures/capture.pcap", packets)

    console.print("[green][✓][/green] Packets saved to captures/capture.pcap")

    return packets
