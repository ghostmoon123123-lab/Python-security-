"""Lab safety: decide whether a target is OK to touch.

Allowed:
  * localhost (127.0.0.0/8 and ::1), where the mini-lab runs
  * hosts inside your VirtualBox host-only subnet (set in lab.json)

Everything else is refused with a TargetRefused error that says why.

Use it in your own scripts:

    from pyhacklab.safety import require_lab_target, TargetRefused

    try:
        ip = require_lab_target(args.target)
    except TargetRefused as err:
        print(f"Refused: {err}")
        sys.exit(1)
"""

from __future__ import annotations

import ipaddress
import json
import socket
import struct
from pathlib import Path
from urllib.parse import urlsplit

from . import paths

DEFAULT_SUBNET = "192.168.56.0/24"  # VirtualBox's default host-only network
MIN_PREFIX = 16  # refuse anything wider than a /16
ROUTE_FILE = Path("/proc/net/route")


class TargetRefused(ValueError):
    """Raised when a target or subnet is outside the lab."""


# ---------------------------------------------------------------- settings

def load_lab() -> dict:
    """Read lab.json, falling back to defaults."""
    data = {"subnet": DEFAULT_SUBNET, "target": ""}
    path = paths.lab_file()
    if path.exists():
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(stored, dict):
                data.update(stored)
        except (OSError, ValueError):
            pass
    return data


def save_lab(data: dict) -> None:
    paths.atomic_write(paths.lab_file(), json.dumps(data, indent=2) + "\n")


# ---------------------------------------------------------------- subnet

def default_gateways(route_file: Path = ROUTE_FILE) -> list[ipaddress.IPv4Address]:
    """Gateways of default routes (Linux), read from /proc/net/route."""
    gateways = []
    try:
        lines = route_file.read_text().splitlines()[1:]
    except OSError:
        return gateways
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "00000000":
            continue
        try:
            raw = struct.pack("<L", int(fields[2], 16))
        except (ValueError, struct.error):
            continue
        gw = ipaddress.IPv4Address(raw)
        if int(gw):
            gateways.append(gw)
    return gateways


def default_route_ifaces(route_file: Path = ROUTE_FILE) -> set[str]:
    """Names of interfaces that carry a default route (your real network)."""
    try:
        lines = route_file.read_text().splitlines()[1:]
    except OSError:
        return set()
    return {f[0] for f in (line.split() for line in lines) if len(f) > 1 and f[1] == "00000000"}


def local_networks() -> list[tuple[str, ipaddress.IPv4Interface]]:
    """(interface, address/prefix) for every IPv4 address on this machine."""
    import subprocess

    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet":
            try:
                found.append((parts[1], ipaddress.IPv4Interface(parts[3])))
            except ValueError:
                continue
    return found


def validate_subnet(text: str, lab: dict | None = None) -> ipaddress.IPv4Network:
    """Return the subnet as a network object, or raise TargetRefused.

    A host-only network is private, small, and has no default gateway
    in it. If your default gateway is inside the subnet, it's almost
    certainly a real network (home, office) and we refuse it.
    """
    lab = lab if lab is not None else load_lab()
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise TargetRefused(f"'{text}' isn't a subnet like {DEFAULT_SUBNET}") from None
    if net.version != 4:
        raise TargetRefused("use an IPv4 host-only subnet, like 192.168.56.0/24")
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
        raise TargetRefused(f"{net} can't be a host-only network")
    if not net.is_private:
        raise TargetRefused(f"{net} is a public range. Host-only networks are private, like 192.168.56.0/24")
    if net.prefixlen < MIN_PREFIX:
        raise TargetRefused(f"{net} is too wide (/{net.prefixlen}). Host-only networks are small, usually /24")
    if not lab.get("allow_gateway_in_subnet"):
        for gw in default_gateways():
            if gw in net:
                raise TargetRefused(
                    f"your default gateway {gw} is inside {net}, so that looks like a real "
                    "network, not host-only. Run `ip -4 addr` and pick the host-only one"
                )
    return net


def lab_network() -> ipaddress.IPv4Network | None:
    """The configured subnet if it's valid, else None (localhost only)."""
    lab = load_lab()
    try:
        return validate_subnet(lab.get("subnet", DEFAULT_SUBNET), lab)
    except TargetRefused:
        return None


# ---------------------------------------------------------------- hosts

def resolve(host: str) -> list[ipaddress._BaseAddress]:
    """Turn a hostname or IP into a list of IP addresses."""
    host = host.strip().strip("[]")
    try:
        return [ipaddress.ip_address(host.split("%")[0])]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        raise TargetRefused(f"can't resolve '{host}' to an IP address") from None
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip not in ips:
            ips.append(ip)
    return ips


def is_allowed_ip(ip, net) -> bool:
    ip = ipaddress.ip_address(ip)
    if ip.is_loopback:
        return True
    return net is not None and ip.version == 4 and ip in net


def check_target(host: str, subnet: str | None = None) -> str:
    """Return the target's IP if it's inside the lab, else raise TargetRefused."""
    if not host or not str(host).strip():
        raise TargetRefused("no target given")
    host = str(host).strip()
    lab = load_lab()
    reason = ""
    try:
        net = validate_subnet(subnet or lab.get("subnet", DEFAULT_SUBNET), lab)
    except TargetRefused as err:
        net, reason = None, str(err)
    ips = resolve(host)
    for ip in ips:
        if not is_allowed_ip(ip, net):
            where = f"{net} or localhost" if net else f"localhost (lab subnet unusable: {reason})"
            shown = host if host == str(ip) else f"{host} ({ip})"
            raise TargetRefused(f"{shown} is outside your lab. Allowed: {where}")
    first = ips[0]
    if net is not None and first in (net.network_address, net.broadcast_address):
        raise TargetRefused(f"{first} is the network/broadcast address of {net}, not a host")
    return str(first)


def require_lab_target(host: str) -> str:
    """Use this at the top of every tool that touches the network."""
    return check_target(host)


def check_url(url: str) -> str:
    """Return the URL if its host is inside the lab, else raise TargetRefused."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise TargetRefused(f"'{url}' isn't an http(s) URL")
    if not parts.hostname:
        raise TargetRefused(f"'{url}' has no host")
    check_target(parts.hostname)
    return url


def check_network(text: str, net=None) -> None:
    """Refuse a CIDR range (like 192.168.56.0/24) unless it's inside the lab."""
    wanted = ipaddress.ip_network(text, strict=False)
    if wanted.version == 4 and wanted.subnet_of(ipaddress.ip_network("127.0.0.0/8")):
        return
    if net is None or wanted.version != 4 or not wanted.subnet_of(net):
        raise TargetRefused(f"{wanted} is outside your lab ({net or 'localhost only'})")
