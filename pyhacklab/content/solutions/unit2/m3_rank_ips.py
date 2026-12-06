# Mission 2.3: Rank the suspicious IPs (answer)
from collections import Counter

from pyhacklab.lablib import parse_failed  # your function from 2.2


def suspicious_ips(path, threshold=5):
    counts = Counter()
    with open(path) as f:
        for line in f:
            hit = parse_failed(line)
            if hit:
                counts[hit["ip"]] += 1
    pairs = []
    for ip, n in counts.items():
        if n >= threshold:
            pairs.append((ip, n))
    return sorted(pairs, key=lambda p: p[1], reverse=True)


if __name__ == "__main__":
    for ip, n in suspicious_ips("data/auth.log"):
        print(f"{ip:<16} {n} failures")
