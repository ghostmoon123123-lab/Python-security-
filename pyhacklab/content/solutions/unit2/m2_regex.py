# Mission 2.2: Regex: pull out user, IP and port (answer)
import re

PATTERN = r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)"


def parse_failed(line):
    m = re.search(PATTERN, line)
    if not m:
        return None
    return {"user": m.group(1), "ip": m.group(2), "port": int(m.group(3))}


def all_failed(path):
    hits = []
    with open(path) as f:
        for line in f:
            hit = parse_failed(line)
            if hit:
                hits.append(hit)
    return hits


if __name__ == "__main__":
    for hit in all_failed("data/auth.log")[:5]:
        print(hit)
