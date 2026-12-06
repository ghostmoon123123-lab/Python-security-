"""Safety net for code run by the app.

When PyHack Lab runs your code (checks, examples, VM tries), it installs
a Python audit hook first. The hook sees every socket connection and
every program launch, and blocks anything aimed outside localhost and
your host-only subnet. Audit hooks can't be removed once installed, so
the net stays up for the whole run.

This protects you from typos and from code that wanders (a crawler that
follows a link off-site, a scanner given the wrong IP). It's a backstop,
not a replacement for calling safety.require_lab_target() yourself.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import sys
import threading
from urllib.parse import urlsplit

from . import safety


class LabSafetyError(RuntimeError):
    """Raised when code tries to reach something outside the lab.

    Deliberately NOT an OSError, so `except OSError:` in a scanner
    can't quietly swallow it.
    """


blocked: list[str] = []  # human-readable record of everything refused
lookups: list[str] = []  # hostnames that were looked up via DNS
_net = None
_installed = False
_local = threading.local()

IPV4_ISH = re.compile(r"^[\d\-,*]+(?:\.[\d\-,*]+){3}$")  # 192.168.56.1-50 etc.
# nmap options that take a value (so the next token is not a target)
NMAP_VALUE_OPTS = {
    "-p", "-oX", "-oN", "-oG", "-oA", "-oS", "-e", "-S", "-D", "-g",
    "--top-ports", "--script", "--script-args", "--max-retries",
    "--host-timeout", "--min-rate", "--max-rate", "--source-port",
    "--exclude", "--data-length", "--ttl", "--version-intensity",
    "--max-rtt-timeout", "--initial-rtt-timeout", "--scan-delay",
    "--dns-servers", "--min-parallelism", "--max-parallelism",
    "--min-hostgroup", "--max-hostgroup", "--stylesheet", "--datadir",
    "-sI", "-b", "--port-ratio", "--exclude-ports", "--proxies",
}
NMAP_FORBIDDEN = {"-iL", "-iR", "--excludefile", "--resume", "--proxies"}


def install(net) -> None:
    """Turn the safety net on for this process (once)."""
    global _net, _installed
    _net = net
    if not _installed:
        sys.addaudithook(_hook)
        _installed = True


def _refuse(what: str) -> None:
    where = f"localhost or {_net}" if _net else "localhost (set your lab subnet to reach the VM)"
    msg = f"Blocked: {what} is outside your lab. Code run by PyHack Lab may only reach {where}."
    blocked.append(msg)
    raise LabSafetyError(msg)


def _hook(event: str, args: tuple) -> None:
    if getattr(_local, "busy", False):
        return
    if event in ("socket.connect", "socket.sendto"):
        _local.busy = True
        try:
            _check_address(args[1])
        finally:
            _local.busy = False
    elif event == "socket.getaddrinfo":
        host = args[0]
        if isinstance(host, bytes):
            host = host.decode(errors="replace")
        if isinstance(host, str) and host and host != "localhost":
            try:
                ipaddress.ip_address(host)
            except ValueError:
                lookups.append(host)
    elif event == "subprocess.Popen":
        _local.busy = True
        try:
            check_command(args[1])
        finally:
            _local.busy = False
    elif event == "os.system":
        _local.busy = True
        try:
            check_command(args[0])
        finally:
            _local.busy = False


def _check_address(address) -> None:
    if not isinstance(address, tuple) or len(address) < 2:
        return  # AF_UNIX path or similar: local by definition
    host, port = address[0], address[1]
    if isinstance(host, bytes):
        host = host.decode(errors="replace")
    try:
        ips = safety.resolve(str(host))
    except safety.TargetRefused:
        return  # can't resolve, so the connect will fail on its own
    for ip in ips:
        if not safety.is_allowed_ip(ip, _net):
            label = str(host) if str(host) == str(ip) else f"{host} ({ip})"
            _refuse(f"{label}:{port}")


# ---------------------------------------------------------------- commands

def _tokens(argv) -> list[str]:
    if isinstance(argv, (str, bytes, os.PathLike)):
        argv = [argv]
    out = []
    for item in argv or []:
        item = os.fsdecode(item) if isinstance(item, (bytes, os.PathLike)) else str(item)
        out.append(item)
    # a shell command line like ["/bin/sh", "-c", "nmap 1.2.3.4"]: split it too
    expanded = []
    for item in out:
        if " " in item or ";" in item or "|" in item or "&" in item:
            try:
                expanded.extend(shlex.split(item.replace(";", " ; ").replace("|", " | ").replace("&", " & ")))
            except ValueError:
                expanded.extend(item.split())
        else:
            expanded.append(item)
    return expanded


def _octet_range(text: str) -> tuple[int, int]:
    """'1-50' -> (1, 50); '*' -> (0, 255); '1,5,9' -> (1, 9)."""
    lows, highs = [], []
    for part in text.split(","):
        if part in ("*", "-", ""):
            lows.append(0)
            highs.append(255)
        elif "-" in part:
            a, b = part.split("-", 1)
            lows.append(int(a) if a else 0)
            highs.append(int(b) if b else 255)
        else:
            lows.append(int(part))
            highs.append(int(part))
    return min(lows), max(highs)


def _check_ipish(token: str) -> bool:
    """Check a token that looks like an IP, CIDR or nmap range. True if handled."""
    try:
        if "/" in token:
            safety.check_network(token, _net)
        else:
            ip = ipaddress.ip_address(token)
            if not safety.is_allowed_ip(ip, _net):
                _refuse(token)
        return True
    except safety.TargetRefused:
        _refuse(token)
    except ValueError:
        pass
    if IPV4_ISH.match(token):
        octets = token.split(".")
        if len(octets) == 4:
            try:
                ranges = [_octet_range(o) for o in octets]
            except ValueError:
                return False
            low = ipaddress.IPv4Address(".".join(str(r[0]) for r in ranges))
            high = ipaddress.IPv4Address(".".join(str(min(r[1], 255)) for r in ranges))
            for ip in (low, high):
                if not safety.is_allowed_ip(ip, _net):
                    _refuse(token)
            return True
    return False


def check_command(argv) -> None:
    """Refuse a command line that names a target outside the lab."""
    tokens = _tokens(argv)
    if not tokens:
        return
    program = os.path.basename(tokens[0])
    is_nmap = program in ("nmap", "nmap.exe")
    skip_next = False
    for token in tokens[1:]:
        if is_nmap and token in NMAP_FORBIDDEN:
            _refuse(f"nmap option {token} (it picks targets PyHack Lab can't check)")
        if "://" in token:
            host = urlsplit(token).hostname
            if host:
                try:
                    safety.check_target(host)
                except safety.TargetRefused:
                    _refuse(token)
            skip_next = False
            continue
        if _check_ipish(token):
            skip_next = False
            continue
        if not is_nmap:
            continue
        if skip_next:
            skip_next = False
            continue
        if token.startswith("-"):
            skip_next = token in NMAP_VALUE_OPTS
            continue
        if token in (";", "|", "&"):
            continue
        # a bare word given to nmap is a target hostname: resolve and check it
        try:
            safety.check_target(token)
        except safety.TargetRefused:
            _refuse(f"nmap target '{token}'")
