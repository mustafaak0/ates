"""Shared helpers: output storage and a tiny HTTP wrapper."""
import json
import pathlib
import ssl
import time
import urllib.request

USER_AGENT = "ATES/0.1 (educational-lab-use)"
OUTPUT_DIR = pathlib.Path("outputs")


def stamp():
    """Timestamp slug used for output file names."""
    return time.strftime("%Y%m%d-%H%M%S")


def ensure_output_dir():
    OUTPUT_DIR.mkdir(exist_ok=True)
    return OUTPUT_DIR


def save_result(module, data):
    """Persist a module's findings dict as JSON under outputs/."""
    ensure_output_dir()
    path = OUTPUT_DIR / f"{stamp()}-{module}.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def http_get(url, timeout=5.0, insecure=False):
    """GET a URL without consuming the body; returns the response object."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)
    return urllib.request.urlopen(req, timeout=timeout)
