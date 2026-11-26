"""Passive recon: DNS, reverse DNS, HTTP(S) headers, robots.txt."""
import re
import socket
import ssl
import urllib.error

from ..utils import http_get

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _open(url, timeout):
    """Fetch with certificate verification; on local trust-store failures,
    retry once without verification (header recon only, loudly announced)."""
    try:
        return http_get(url, timeout=timeout)
    except (ssl.SSLError, urllib.error.URLError) as exc:
        if "CERTIFICATE_VERIFY_FAILED" not in str(exc):
            raise
        print(f"[!] TLS verify failed for {url} - retrying unverified (recon only)")
        return http_get(url, timeout=timeout, insecure=True)


def run(target, timeout=5.0):
    data = {"module": "recon", "target": target}
    print(f"[*] Target: {target}")

    # --- DNS / reverse DNS -------------------------------------------------
    addrs = []
    try:
        infos = socket.getaddrinfo(target, None)
        addrs = sorted({info[4][0] for info in infos})
    except socket.gaierror as exc:
        data["dns_error"] = str(exc)
    data["dns"] = addrs
    if addrs:
        print("[+] DNS: " + ", ".join(addrs))
    else:
        print("[-] DNS lookup failed")

    if addrs:
        try:
            data["reverse_dns"] = socket.gethostbyaddr(addrs[0])[0]
            print(f"[+] Reverse DNS: {data['reverse_dns']}")
        except socket.herror:
            data["reverse_dns"] = None

    # --- HTTP(S) reachability + headers ------------------------------------
    headers = {}
    for scheme in ("http", "https"):
        url = f"{scheme}://{target}/"
        try:
            with _open(url, timeout) as resp:
                entry = {"status": resp.status,
                         "server": resp.headers.get("Server"),
                         "headers": dict(resp.headers.items())}
                body = resp.read(8192).decode("utf-8", "replace")
                match = TITLE_RE.search(body)
                entry["title"] = match.group(1).strip() if match else None
                headers[scheme] = entry
                print(f"[+] {scheme.upper()} up: {resp.status} "
                      f"(Server: {entry['server'] or '?'}, Title: {entry['title'] or '-'})")
        except Exception as exc:  # noqa: BLE001 - report any transport error
            headers[scheme] = {"error": str(exc)}
            print(f"[-] {scheme.upper()} failed: {exc}")
    data["http"] = headers

    # --- robots.txt ---------------------------------------------------------
    robots = None
    for scheme in ("https", "http"):
        try:
            with _open(f"{scheme}://{target}/robots.txt", timeout) as resp:
                robots = resp.read(65536).decode("utf-8", "replace")
                data["robots_url"] = f"{scheme}://{target}/robots.txt"
                break
        except Exception:
            continue
    if robots:
        interesting = [line.strip() for line in robots.splitlines()
                       if line.strip().lower().startswith(
                           ("disallow:", "allow:", "sitemap:", "user-agent:"))]
        data["robots_interesting"] = interesting[:60]
        print(f"[+] robots.txt ({len(interesting)} directives):")
        for line in interesting[:10]:
            print(f"    {line}")
    else:
        data["robots_interesting"] = []
        print("[-] robots.txt not found")

    return data
