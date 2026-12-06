# Mission 2.3: Rank the suspicious IPs
from collections import Counter

from pyhacklab.lablib import parse_failed  # your function from 2.2


def suspicious_ips(path, threshold=5):
    # TODO: return a list of (ip, failures) pairs,
    #       only for IPs with failures >= threshold,
    #       most failures first
    return []


if __name__ == "__main__":
    for ip, n in suspicious_ips("data/auth.log"):
        print(f"{ip:<16} {n} failures")
