from rich.console import Console
from rich.table import Table

from capture import capture_packets
from analyzer import analyze_packets
from detector import detect_suspicious
from report import export_report

console = Console()


def main():
    console.print("[bold cyan]==============================[/bold cyan]")
    console.print("[bold green] NetSleuth CLI v1.0[/bold green]")
    console.print("[bold cyan]==============================[/bold cyan]\n")

    # Capture packets
    packets = capture_packets(20)

    # Analyze packets
    stats, src_ips, dst_ips = analyze_packets(packets)

    # Detect suspicious activity
    alerts = detect_suspicious(packets)

    # Display Statistics
    table = Table(title="Traffic Statistics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")

    for key, value in stats.items():
        table.add_row(key, str(value))

    console.print(table)

    # Top Source IPs
    src_table = Table(title="Top Source IPs")
    src_table.add_column("IP")
    src_table.add_column("Packets")

    for ip, count in src_ips.most_common(5):
        src_table.add_row(ip, str(count))

    console.print(src_table)

    # Top Destination IPs
    dst_table = Table(title="Top Destination IPs")
    dst_table.add_column("IP")
    dst_table.add_column("Packets")

    for ip, count in dst_ips.most_common(5):
        dst_table.add_row(ip, str(count))

    console.print(dst_table)

    # Alerts
    if alerts:
        console.print("\n[bold red]Suspicious Activity Detected[/bold red]")
        for alert in alerts:
            console.print(f"[red]- {alert}[/red]")
    else:
        console.print("\n[green]No suspicious activity detected.[/green]")

    # Export report
    export_report(stats, src_ips, dst_ips, alerts)

    console.print("\n[bold green]Analysis Complete![/bold green]")


if __name__ == "__main__":
    main()
