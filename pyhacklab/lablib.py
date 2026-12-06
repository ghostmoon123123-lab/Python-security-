"""Finished versions of earlier missions, so later starters can build on them.

Each later mission imports what it needs from here, so you can focus on
the new idea. These match what you wrote yourself: open your own
workspace file next to this one and compare.
"""

from __future__ import annotations

import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter

# ---- Unit 2: parsing ------------------------------------------------------

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)")
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"'
)
SCANNER_TOOLS = ["nikto", "sqlmap", "nmap", "gobuster", "dirbuster", "wpscan"]


def parse_failed(line: str) -> dict | None:
    m = FAILED_RE.search(line)
    if not m:
        return None
    return {"user": m.group(1), "ip": m.group(2), "port": int(m.group(3))}


def suspicious_ips(path: str, threshold: int = 5) -> list[tuple[str, int]]:
    counts = Counter()
    with open(path) as f:
        for line in f:
            hit = parse_failed(line)
            if hit:
                counts[hit["ip"]] += 1
    pairs = [(ip, n) for ip, n in counts.items() if n >= threshold]
    return sorted(pairs, key=lambda p: p[1], reverse=True)


def parse_access(line: str) -> dict | None:
    m = ACCESS_RE.search(line)
    if not m:
        return None
    hit = m.groupdict()
    hit["status"] = int(hit["status"])
    return hit


def find_scanners(path: str, max_404: int = 5) -> set[str]:
    not_found = Counter()
    found = set()
    with open(path) as f:
        for line in f:
            hit = parse_access(line)
            if hit is None:
                continue
            if hit["status"] == 404:
                not_found[hit["ip"]] += 1
            if any(tool in hit["agent"].lower() for tool in SCANNER_TOOLS):
                found.add(hit["ip"])
    found.update(ip for ip, n in not_found.items() if n >= max_404)
    return found


# ---- Unit 4: networking ---------------------------------------------------

def is_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            return sock.recv(1024).decode(errors="replace").strip()
    except OSError:
        return ""


# ---- Unit 6: automation ---------------------------------------------------

def parse_ports(spec: str) -> list[int]:
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if lo > hi:
                raise ValueError(f"bad range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"bad port: {port}")
    return sorted(ports)


def nmap_cmd(target: str, ports: str, xml_out: str) -> list[str]:
    return ["nmap", "-sV", "-p", ports, "-oX", xml_out, target]


def run(cmd: list[str], timeout: int = 900) -> tuple[int, str]:
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return result.returncode, result.stdout


def parse_nmap(path: str) -> list[dict]:
    root = ET.parse(path).getroot()
    found = []
    for host in root.iter("host"):
        addr = host.find("address").get("addr")
        for port in host.iter("port"):
            if port.find("state").get("state") != "open":
                continue
            service = port.find("service")
            svc = service if service is not None else ET.Element("service")
            found.append({
                "host": addr,
                "port": int(port.get("portid")),
                "proto": port.get("protocol"),
                "service": svc.get("name", ""),
                "product": svc.get("product", ""),
                "version": svc.get("version", ""),
            })
    return sorted(found, key=lambda d: d["port"])
