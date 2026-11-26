"""Signature + behaviour scan over Apache/Nginx-style access logs.

Works on logs produced by ``ates simulate`` as well as real access logs.
Pairs with ``simulate`` to form a red/blue training loop: plant, then detect.
"""
import re
from collections import Counter

LINE_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) ')

SIGNATURES = {
    "SQLi": re.compile(
        r"(?:%27|')(?:%20|\s)*(?:or|and|union|select|insert|drop)(?:%20|[\s;])",
        re.IGNORECASE),
    "Path traversal": re.compile(
        r"(?:\.\./|%2e%2e%2f|%2e%2e/|\.\.%2f)", re.IGNORECASE),
    "XSS": re.compile(
        r"(?:<script|%3cscript|onerror(?:\s|%20)*(?:=|%3d)|"
        r"javascript(?:\s|%20)*(?::|%3a))", re.IGNORECASE),
    "Command injection": re.compile(
        r"(?:;|%3b)(?:%20|\s)*(?:cat|ls|id|whoami|wget|curl|nc)\b",
        re.IGNORECASE),
    "Scanner UA": re.compile(
        r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|havij", re.IGNORECASE),
}

BRUTE_401_THRESHOLD = 5    # >= N 401 responses from one IP
ENUM_404_THRESHOLD = 12    # >= N 404 responses from one IP


def run(logfile):
    alerts = []
    per_ip_401 = Counter()
    per_ip_404 = Counter()
    total = skipped = 0

    with open(logfile, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            match = LINE_RE.match(line)
            if not match:
                if line.strip():
                    skipped += 1
                continue
            total += 1
            ip, _when, _method, path, status = match.groups()
            status = int(status)

            for name, rx in SIGNATURES.items():
                haystack = line if name == "Scanner UA" else path
                if rx.search(haystack):
                    alerts.append(
                        {"type": name, "line": lineno, "ip": ip, "path": path})

            if status == 401:
                per_ip_401[ip] += 1
            elif status == 404:
                per_ip_404[ip] += 1

    for ip, count in per_ip_401.items():
        if count >= BRUTE_401_THRESHOLD:
            alerts.append({"type": "Brute force (behaviour)", "ip": ip,
                           "detail": f"{count} x HTTP 401"})
    for ip, count in per_ip_404.items():
        if count >= ENUM_404_THRESHOLD:
            alerts.append({"type": "Dir enumeration (behaviour)", "ip": ip,
                           "detail": f"{count} x HTTP 404"})

    by_type = Counter(alert["type"] for alert in alerts)
    print(f"[*] Parsed {total} lines ({skipped} skipped) from {logfile}")
    if not by_type:
        print("[-] No attack indicators found")
    else:
        print(f"[!] {len(alerts)} alerts:")
        for alert_type, count in by_type.most_common():
            print(f"    {alert_type:<28} {count}")
        for alert in alerts[:8]:
            detail = alert.get("detail") or alert.get("path", "")
            line_no = alert.get("line", "?")
            print(f"    line {line_no:>5} | {alert['ip']:<15} | "
                  f"{alert['type']}: {detail}")
        if len(alerts) > 8:
            print(f"    ... and {len(alerts) - 8} more")

    return {"module": "detect", "logfile": str(logfile),
            "lines_parsed": total, "alerts_total": len(alerts),
            "by_type": dict(by_type), "alerts": alerts[:200]}
