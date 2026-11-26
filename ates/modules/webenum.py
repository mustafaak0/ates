"""Web directory / endpoint enumeration (lab-safe GET probes)."""
import urllib.error
from concurrent.futures import ThreadPoolExecutor

from ..utils import http_get

DEFAULT_WORDS = [
    "admin", "admin/", "administrator", "login", "logout", "signin",
    "dashboard", "profile", "backup", "backups", "bak", "db", "database",
    "dump.sql", "old", "test", "dev", "api", "api/v1", "swagger",
    "swagger.json", "docs", "api-docs", ".git/HEAD", ".env", ".htaccess",
    ".htpasswd", "robots.txt", "sitemap.xml", "uploads", "upload", "files",
    "private", "secret", "config", "console", "phpmyadmin", "adminer.php",
    "wp-admin", "wp-login.php", "xmlrpc.php", "cgi-bin/", "server-status",
    ".svn/entries", ".DS_Store", "index.bak", "backup.zip", "site.zip",
    "secret.txt",
]

INTERESTING = {200, 201, 204, 301, 302, 303, 307, 308, 401, 403}


def load_words(path):
    if not path:
        return list(DEFAULT_WORDS)
    with open(path, encoding="utf-8") as fh:
        return [line.strip() for line in fh
                if line.strip() and not line.startswith("#")]


def _probe(base, word, timeout):
    url = f"{base.rstrip('/')}/{word}"
    try:
        with http_get(url, timeout=timeout) as resp:
            size = len(resp.read(2048))
            return word, resp.status, size
    except urllib.error.HTTPError as exc:
        try:
            size = len(exc.read(2048))
        except Exception:
            size = 0
        return word, exc.code, size
    except Exception:
        return word, None, 0


def run(url, wordlist=None, threads=16, timeout=5.0):
    words = load_words(wordlist)
    data = {"module": "webenum", "target": url, "probed": len(words)}
    print(f"[*] Enumerating {url} with {len(words)} words")

    results = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(_probe, url, word, timeout) for word in words]
        for future in futures:
            results.append(future.result())

    found = sorted((r for r in results if r[1] in INTERESTING),
                   key=lambda r: (r[1], r[0]))
    for word, status, size in found:
        print(f"[+] {status} /{word} ({size}+ bytes)")

    errors = sum(1 for r in results if r[1] is None)
    data["found"] = [{"path": word, "status": status, "size": size}
                     for word, status, size in found]
    data["errors"] = errors
    print(f"[*] Done: {len(found)} interesting, {errors} unreachable")
    return data
