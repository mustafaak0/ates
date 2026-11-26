"""ATES command-line interface.

Educational / authorized-lab use only. See README.md for the ethics statement.
"""
import argparse

from . import __version__
from .utils import save_result

TAGLINE = "Adversarial Testing & Emulation Suite | educational / authorized-lab use only"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ates",
        description="ATES - educational red-team toolkit for lab environments.",
    )
    parser.add_argument("--version", action="version", version=f"ATES {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_recon = sub.add_parser(
        "recon", help="passive recon: DNS, reverse DNS, HTTP(S) headers, robots.txt")
    p_recon.add_argument("target", help="hostname (e.g. example.com)")
    p_recon.add_argument("--timeout", type=float, default=5.0)

    p_scan = sub.add_parser("portscan", help="TCP connect scan")
    p_scan.add_argument("target", help="hostname or IP")
    p_scan.add_argument(
        "--ports", default="top",
        help="'top', a range like 1-1024, or a list like 22,80,443 (default: top)")
    p_scan.add_argument("--threads", type=int, default=64)
    p_scan.add_argument("--timeout", type=float, default=1.0)

    p_web = sub.add_parser("webenum", help="web directory / endpoint enumeration")
    p_web.add_argument("url", help="base URL (e.g. http://127.0.0.1:3000)")
    p_web.add_argument(
        "--wordlist", default=None,
        help="optional wordlist file, one path per line (default: built-in list)")
    p_web.add_argument("--threads", type=int, default=16)
    p_web.add_argument("--timeout", type=float, default=5.0)

    p_sim = sub.add_parser(
        "simulate",
        help="generate a synthetic access log with planted attacks (blue-team training)")
    p_sim.add_argument("--lines", type=int, default=500,
                       help="number of normal (noise) lines")
    p_sim.add_argument("--out", default=None,
                       help="output log path (default: outputs/<stamp>-simulated.log)")
    p_sim.add_argument("--seed", type=int, default=None,
                       help="seed for repeatable output")

    p_det = sub.add_parser(
        "detect", help="scan an access log for attack signatures and behaviour")
    p_det.add_argument("logfile")

    p_rep = sub.add_parser(
        "report", help="build Markdown + HTML report from outputs/*.json")
    p_rep.add_argument("--outdir", default="outputs")

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    print(f"ATES v{__version__}")
    print(TAGLINE)
    print("-" * 64)

    try:
        if args.command == "recon":
            from .modules import recon
            data = recon.run(args.target, timeout=args.timeout)
        elif args.command == "portscan":
            from .modules import portscan
            data = portscan.run(args.target, ports=args.ports,
                                threads=args.threads, timeout=args.timeout)
        elif args.command == "webenum":
            from .modules import webenum
            data = webenum.run(args.url, wordlist=args.wordlist,
                               threads=args.threads, timeout=args.timeout)
        elif args.command == "simulate":
            from .modules import simulate
            data = simulate.run(lines=args.lines, out=args.out, seed=args.seed)
        elif args.command == "detect":
            from .modules import detect
            data = detect.run(args.logfile)
        else:  # report
            from .modules import reporter
            data = reporter.run(args.outdir)
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        return 130

    if args.command != "report" and data is not None:
        path = save_result(args.command, data)
        print(f"[*] Saved: {path}")
    return 0
