# Mission 2.5: Spot the scanners
from collections import Counter

from pyhacklab.lablib import parse_access  # your function from 2.4

TOOLS = ["nikto", "sqlmap", "nmap", "gobuster", "dirbuster", "wpscan"]


def find_scanners(path, max_404=5):
    # TODO: return a SET of IPs that either
    #   - got max_404 or more 404 responses, or
    #   - used a user agent that mentions one of TOOLS (any case)
    # Some lines are junk: parse_access() gives None for those. Skip them.
    return set()


if __name__ == "__main__":
    print(sorted(find_scanners("data/access.log")))
