# Mission 6.5: One command, scan to summary
#   python workspace/unit6/m5_summary.py 127.0.0.1 --xml data/nmap_sample.xml
#   python workspace/unit6/m5_summary.py 192.168.56.101        (runs nmap)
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

    # TODO 1: check the target with require_lab_target(). If it raises
    #         TargetRefused, print "Refused: <reason>" and return 1.
    # TODO 2: if args.xml is set, use that file. Otherwise run nmap with
    #         nmap_cmd(ip, args.ports, f"reports/nmap_{ip}.xml") and use that file.
    # TODO 3: print one line per open port, like:
    #         21/tcp  ftp  vsftpd 2.3.4
    #         and return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
