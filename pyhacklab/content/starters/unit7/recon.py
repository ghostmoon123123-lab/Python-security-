"""recon.py: my lab recon tool.

Run it from the project folder:
    python workspace/unit7/recon.py 127.0.0.1 -p 40000-40100          (mini-lab)
    python workspace/unit7/recon.py 192.168.56.101 -o reports/recon.md  (your VM)

You build this across missions 7.1 to 7.4. Copy in your own functions
from earlier missions (open workspace/unit4 and unit6): that's what
they're for. Adapt them where the arguments differ.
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
    # TODO 7.1: target (positional), -p/--ports (default "1-1024"),
    #           -o/--out (default None), -t/--timeout (float, default 0.5)
    return parser


def parse_ports(spec):
    # TODO 7.1: your parse_ports() from workspace/unit6/m1_ports.py
    return []


# ---- 7.2: scan + banners ---------------------------------------------------

def is_open(host, port, timeout):
    # TODO 7.2: from workspace/unit4/m1_is_open.py
    return False


def scan(host, ports, timeout):
    # TODO 7.2: threaded, from workspace/unit4/m4_threaded_scan.py
    return []


def grab_banner(host, port, timeout):
    # TODO 7.2: from workspace/unit4/m2_banner.py
    return ""


# ---- 7.3: web info ---------------------------------------------------------

def web_info(host, port, timeout):
    # TODO 7.3: GET http://host:port/ and return
    #   {"status": <int>, "server": <Server header or "">, "title": <the page's <title> or "">}
    #   Return None if the request fails.
    return None


# ---- glue ------------------------------------------------------------------

def collect(host, ports, timeout):
    # TODO 7.2: for each open port, make {"port": port, "banner": grab_banner(...)}
    # TODO 7.3: if the port is in WEB_PORTS, also add "web": web_info(...)
    return []


# ---- 7.4: report -----------------------------------------------------------

def build_report(target, findings):
    # TODO 7.4: return markdown text with:
    #   "# Recon report: <target>" and a "Generated: <date and time>" line
    #   "## Open ports" and a table:  | Port | Banner |   (use - for no banner)
    #   "## Web" and, for each finding with "web":
    #       "- port <port>: <status>, server <server>, title <title>"
    return ""


def main(argv=None):
    args = build_parser().parse_args(argv)
    # TODO 7.1: check args.target with require_lab_target().
    #           On TargetRefused: print "Refused: <reason>" and return 1.
    # TODO 7.4: ports = parse_ports(args.ports), findings = collect(...),
    #           text = build_report(...). Print it. If args.out is set, write it there too.
    return 0


if __name__ == "__main__":
    sys.exit(main())
