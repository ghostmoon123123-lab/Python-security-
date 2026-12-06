# Mission 6.5: One command, scan to summary (answer)
import argparse
import sys

from pyhacklab.lablib import nmap_cmd, parse_nmap, run  # from 6.3 and 6.4
from pyhacklab.safety import TargetRefused, require_lab_target


def main(argv=None):
    parser = argparse.ArgumentParser(description="nmap to a clean summary (lab only)")
    parser.add_argument("target")
    parser.add_argument("-p", "--ports", default="1-1024")
    parser.add_argument("--xml", help="read this saved nmap XML instead of scanning")
    args = parser.parse_args(argv)

    try:
        ip = require_lab_target(args.target)
    except TargetRefused as err:
        print(f"Refused: {err}")
        return 1

    xml_path = args.xml
    if xml_path is None:
        xml_path = f"reports/nmap_{ip}.xml"
        print(f"Scanning {ip} ports {args.ports} (this can take a minute)...")
        code, _ = run(nmap_cmd(ip, args.ports, xml_path))
        if code != 0:
            print(f"nmap failed with exit code {code}")
            return code

    for svc in parse_nmap(xml_path):
        line = f"{svc['port']}/{svc['proto']}  {svc['service']}  {svc['product']} {svc['version']}"
        print(line.rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
