# Mission 2.5: Spot the scanners (answer)
from collections import Counter

from pyhacklab.lablib import parse_access  # your function from 2.4

TOOLS = ["nikto", "sqlmap", "nmap", "gobuster", "dirbuster", "wpscan"]


def find_scanners(path, max_404=5):
    not_found = Counter()
    found = set()
    with open(path) as f:
        for line in f:
            hit = parse_access(line)
            if hit is None:
                continue
            if hit["status"] == 404:
                not_found[hit["ip"]] += 1
            agent = hit["agent"].lower()
            if any(tool in agent for tool in TOOLS):
                found.add(hit["ip"])
    for ip, n in not_found.items():
        if n >= max_404:
            found.add(ip)
    return found


if __name__ == "__main__":
    print(sorted(find_scanners("data/access.log")))
