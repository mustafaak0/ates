"""TCP connect scan for lab targets (full connect, no raw sockets needed)."""
import concurrent.futures
import socket

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2049, 2121, 2375, 2376, 3000, 3306, 3389, 5432, 5900, 5984,
    6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017,
]


def parse_ports(spec):
    """Parse 'top', '1-1024' or '22,80,443' into a sorted port list."""
    spec = (spec or "").strip()
    if not spec or spec.lower() == "top":
        return list(TOP_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def _service(port):
    try:
        return socket.getservbyport(port)
    except OSError:
        return "?"


def run(target, ports="top", threads=64, timeout=1.0):
    port_list = parse_ports(ports)
    data = {"module": "portscan", "target": target, "scanned": len(port_list)}

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror as exc:
        print(f"[-] Cannot resolve {target}: {exc}")
        data["error"] = str(exc)
        return data

    print(f"[*] Connect scan {target} ({ip}), {len(port_list)} ports, "
          f"timeout {timeout}s")

    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except OSError:
            return None

    open_ports = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for port in pool.map(check, port_list):
            if port is not None:
                open_ports[port] = _service(port)
                print(f"[+] {port:<6} open  ({open_ports[port]})")

    data["open_ports"] = {str(port): svc for port, svc in sorted(open_ports.items())}
    print(f"[*] Done: {len(open_ports)} open / {len(port_list)} scanned")
    return data
