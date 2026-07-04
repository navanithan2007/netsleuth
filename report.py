import json

def export_report(stats, src_ips, dst_ips, alerts):

    report = {
        "statistics": stats,
        "top_source_ips": dict(src_ips.most_common(5)),
        "top_destination_ips": dict(dst_ips.most_common(5)),
        "alerts": alerts if alerts else ["No threats detected"]
    }

    with open("reports/report.json", "w") as f:
        json.dump(report, f, indent=4)

    print("[+] Report saved to reports/report.json")
