"""Generate a synthetic Apache-style access log with planted attack traffic.

The log is meant for blue-team practice: feed it to ``ates detect`` or your
own SIEM / log-analysis workflow and see whether the planted activity is
caught. Every planted line comes from the reserved attacker IP so ground
truth is easy to check.
"""
import pathlib
import random
import time
import urllib.parse

from ..utils import OUTPUT_DIR, ensure_output_dir

ATTACKER_IP = "203.0.113.66"  # TEST-NET-3, documentation range

NORMAL_CLIENTS = (
    [f"10.0.0.{i}" for i in (3, 7, 11, 23, 42, 51, 68, 77, 84, 99)]
    + ["172.16.0.4", "172.16.0.9", "192.168.1.21", "192.168.1.34"]
)
NORMAL_PATHS = [
    "/", "/index.html", "/shop", "/api/products", "/api/products/1",
    "/assets/app.js", "/assets/style.css", "/images/logo.png", "/contact",
    "/about", "/cart", "/search?q=juice", "/faq",
]
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
    "curl/8.5.0",
    "python-requests/2.31.0",
]


def _fmt(when, ip, method, path, status, size, agent):
    stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(when))
    return (f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" '
            f'{status} {size} "-" "{agent}"')


def _sqli_burst():
    payloads = ["' OR 1=1--", "' UNION SELECT NULL,NULL,NULL--", "admin'--",
                "1' AND SLEEP(3)--", "' OR 'a'='a"]
    rows = []
    for payload in payloads:
        encoded = urllib.parse.quote(payload, safe="")
        rows.append(("GET", f"/api/products?q={encoded}", 200, 512, "sqlmap/1.7.2"))
    return rows


def _traversal_burst():
    payloads = ["../../etc/passwd", "../../../etc/shadow",
                "..%2f..%2f..%2fetc%2fpasswd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                "....//....//etc/passwd"]
    rows = []
    for i, payload in enumerate(payloads):
        rows.append(("GET", f"/index.php?page={payload}",
                     200 if i % 2 == 0 else 403, 768,
                     "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
    return rows


def _xss_burst():
    payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
                "javascript:alert(document.cookie)"]
    rows = []
    for payload in payloads:
        encoded = urllib.parse.quote(payload, safe="")
        rows.append(("GET", f"/search?q={encoded}", 200, 431,
                     "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
    return rows


def _brute_burst():
    # 12 failed logins then one "successful" - stealthy user-agent so only
    # behavioural detection (401 count per IP) catches it.
    rows = [("POST", "/login", 401, 489,
             "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")] * 12
    rows.append(("POST", "/login", 200, 1204,
                 "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
    return rows


def _enum_burst():
    paths = ["/admin", "/administrator", "/backup.zip", "/db.sql", "/.env",
             "/phpmyadmin", "/secret", "/.git/config", "/server-status",
             "/wp-login.php", "/console", "/test.php", "/backup/",
             "/admin.php", "/dump.sql"]
    return [("GET", path, 404, 196,
             "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") for path in paths]


BURSTS = [
    ("sqli", _sqli_burst),
    ("path_traversal", _traversal_burst),
    ("xss", _xss_burst),
    ("brute_force", _brute_burst),
    ("dir_enumeration", _enum_burst),
]


def run(lines=500, out=None, seed=None):
    rng = random.Random(seed)
    end = time.time()
    start = end - 3600  # logs span the past hour

    entries = []
    for _ in range(max(1, lines)):
        when = rng.uniform(start, end - 600)
        entries.append((when, _fmt(
            when, rng.choice(NORMAL_CLIENTS), "GET", rng.choice(NORMAL_PATHS),
            200 if rng.random() < 0.93 else 404, rng.randint(256, 51400),
            rng.choice(AGENTS))))

    planted = {}
    for name, builder in BURSTS:
        burst = builder()
        t0 = rng.uniform(start, end - 600)
        for k, (method, path, status, size, agent) in enumerate(burst):
            when = t0 + k * rng.uniform(0.2, 2.0)
            entries.append((when, _fmt(when, ATTACKER_IP, method, path,
                                       status, size, agent)))
        planted[name] = len(burst)

    entries.sort(key=lambda entry: entry[0])
    log_text = "\n".join(text for _, text in entries) + "\n"

    if out:
        path = pathlib.Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        ensure_output_dir()
        path = OUTPUT_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-simulated.log"
    path.write_text(log_text, encoding="utf-8")

    attack_count = sum(planted.values())
    print(f"[+] Wrote {len(entries)} lines "
          f"({len(entries) - attack_count} noise + {attack_count} attack) -> {path}")
    print(f"[+] Planted: {planted}")
    print(f"[+] Ground truth attacker IP: {ATTACKER_IP}")

    return {"module": "simulate", "log_file": str(path),
            "total_lines": len(entries), "planted": planted,
            "attacker_ip": ATTACKER_IP}
