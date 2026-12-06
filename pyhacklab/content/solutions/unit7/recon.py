"""recon.py: my lab recon tool (answer).

Run it from the project folder:
    python workspace/unit7/recon.py 127.0.0.1 -p 40000-40100          (mini-lab)
    python workspace/unit7/recon.py 192.168.56.101 -o reports/recon.md  (your VM)
"""
import argparse
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import requests

from pyhacklab.safety import TargetRefused, require_lab_target

WEB_PORTS = {80, 8080, 8180, 40080}


# ---- 7.1: arguments + safety ----------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(description="Lab recon: scan, banners, web info, report")
    parser.add_argument("target", help="host to scan (must be in your lab)")
    parser.add_argument("-p", "--ports", default="1-1024", help="ports, like 22,80,8000-8100")
    parser.add_argument("-o", "--out", default=None, help="write the markdown report here")
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="seconds per port")
    return parser


def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if lo > hi:
                raise ValueError(f"backwards range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"bad port: {port}")
    return sorted(ports)


# ---- 7.2: scan + banners ---------------------------------------------------

def is_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan(host, ports, timeout):
    def check(port):
        return port, is_open(host, port, timeout)

    with ThreadPoolExecutor(max_workers=100) as pool:
        results = pool.map(check, ports)
    return sorted(port for port, up in results if up)


def grab_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            data = s.recv(1024)
    except OSError:
        return ""
    return data.decode(errors="replace").strip()


# ---- 7.3: web info ---------------------------------------------------------

def web_info(host, port, timeout):
    try:
        r = requests.get(f"http://{host}:{port}/", timeout=timeout)
    except requests.RequestException:
        return None
    m = re.search(r"<title>(.*?)</title>", r.text, re.IGNORECASE | re.DOTALL)
    return {
        "status": r.status_code,
        "server": r.headers.get("Server", ""),
        "title": m.group(1).strip() if m else "",
    }


# ---- glue ------------------------------------------------------------------

def collect(host, ports, timeout):
    findings = []
    for port in scan(host, ports, timeout):
        found = {"port": port, "banner": grab_banner(host, port, max(timeout, 2))}
        if port in WEB_PORTS:
            found["web"] = web_info(host, port, max(timeout, 3))
        findings.append(found)
    return findings


# ---- 7.4: report -----------------------------------------------------------

def build_report(target, findings):
    lines = [
        f"# Recon report: {target}",
        "",
        f"Generated: {datetime.now():%Y-%m-%d %H:%M}",
        "",
        "## Open ports",
        "",
        "| Port | Banner |",
        "|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f['port']} | {f['banner'] or '-'} |")
    lines += ["", "## Web", ""]
    for f in findings:
        web = f.get("web")
        if web:
            lines.append(f"- port {f['port']}: {web['status']}, server {web['server'] or '-'}, title {web['title'] or '-'}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        ip = require_lab_target(args.target)
    except TargetRefused as err:
        print(f"Refused: {err}")
        return 1
    ports = parse_ports(args.ports)
    print(f"Scanning {ip}, {len(ports)} ports...")
    findings = collect(ip, ports, args.timeout)
    text = build_report(ip, findings)
    print(text)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
        print(f"Saved to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
