import datetime
import json
import sys
from pathlib import Path


def md_safe(value, limit=50):
    """Make attacker-controlled text safe to put inside Markdown."""
    text = repr(str(value))[1:-1]  # shows control characters literally
    if len(text) > limit:
        text = text[:limit] + "..."
    return "".join(f"&#{ord(c)};" if c in "&<>|`[]*_~\\:@" else c for c in text)

def table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(v) for v in row) + " |" for row in rows]
    return lines

def analyze_logs(log_file):
    """Enhanced honeypot log analysis with temporal and behavioral patterns"""
    ip_analysis = {}
    port_analysis = {}
    hourly_attacks = {}
    data_patterns = {}
    skipped = 0

    with open(log_file, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if not line.strip():
                continue
            # Read and validate the whole entry before updating any statistics
            try:
                activity = json.loads(line)
                timestamp = datetime.datetime.fromisoformat(activity['timestamp'])
                ip = str(activity['remote_ip'])
                port = int(activity['port'])
                payload = activity['data'].strip()
            except (ValueError, KeyError, TypeError, AttributeError):
                skipped += 1
                continue

            stats = ip_analysis.setdefault(ip, {
                'total_attempts': 0,
                'first_seen': timestamp,
                'last_seen': timestamp,
                'targeted_ports': set(),
                'unique_payloads': set()
            })
            stats['total_attempts'] += 1
            stats['first_seen'] = min(stats['first_seen'], timestamp)
            stats['last_seen'] = max(stats['last_seen'], timestamp)
            stats['targeted_ports'].add(port)

            hourly_attacks[timestamp.hour] = hourly_attacks.get(timestamp.hour, 0) + 1

            port_stats = port_analysis.setdefault(port, {
                'total_attempts': 0,
                'unique_ips': set(),
                'unique_payloads': set()
            })
            port_stats['total_attempts'] += 1
            port_stats['unique_ips'].add(ip)

            if payload:
                stats['unique_payloads'].add(payload)
                port_stats['unique_payloads'].add(payload)
                data_patterns[payload] = data_patterns.get(payload, 0) + 1

    return build_report(Path(log_file).name, ip_analysis, port_analysis,
                        hourly_attacks, data_patterns, skipped)

def build_report(name, ip_analysis, port_analysis, hourly_attacks,
                 data_patterns, skipped):
    total = sum(hourly_attacks.values())
    sorted_ips = sorted(ip_analysis.items(),
                        key=lambda x: x[1]['total_attempts'], reverse=True)[:10]
    sorted_ports = sorted(port_analysis.items(),
                          key=lambda x: x[1]['total_attempts'], reverse=True)
    sorted_payloads = sorted(data_patterns.items(),
                             key=lambda x: x[1], reverse=True)[:10]

    report = [f"# Honeypot Analysis Report: {name}", "",
              f"- Events analyzed: {total}",
              f"- Lines skipped: {skipped}"]

    report += ["", "## Top 10 Most Active IPs", ""]
    report += table(["IP", "Attempts", "Active duration", "Unique ports"],
                    [(md_safe(ip), s['total_attempts'],
                      s['last_seen'] - s['first_seen'], len(s['targeted_ports']))
                     for ip, s in sorted_ips])

    report += ["", "## Port Targeting Analysis", ""]
    report += table(["Port", "Attempts", "Unique IPs", "Unique payloads"],
                    [(p, s['total_attempts'], len(s['unique_ips']),
                      len(s['unique_payloads'])) for p, s in sorted_ports])

    report += ["", "## Hourly Attack Distribution", ""]
    report += table(["Hour", "Attempts"],
                    [(f"{h:02d}", hourly_attacks[h]) for h in sorted(hourly_attacks)])

    report += ["", "## Attacker Sophistication Analysis", "",
               "Score = 0.4 × unique ports + 0.6 × unique payloads", ""]
    report += table(["IP", "Score"],
                    [(md_safe(ip), f"{len(s['targeted_ports']) * 0.4 + len(s['unique_payloads']) * 0.6:.2f}")
                     for ip, s in sorted_ips])

    report += ["", "## Top 10 Most Common Payloads", ""]
    report += table(["Count", "Payload"],
                    [(count, md_safe(p)) for p, count in sorted_payloads])

    return "\n".join(report) + "\n"

def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 analyzer.py <log_file>")

    log_file = Path(sys.argv[1])
    if not log_file.is_file():
        sys.exit(f"File not found: {log_file}")

    out_file = log_file.with_suffix('.md')
    if out_file == log_file:
        sys.exit("The log file is already a .md file; refusing to overwrite it.")

    out_file.write_text(analyze_logs(log_file), encoding='utf-8')
    print(f"Report written to {out_file}")

if __name__ == "__main__":
    main()
