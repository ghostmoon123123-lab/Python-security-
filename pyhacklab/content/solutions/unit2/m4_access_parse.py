# Mission 2.4: Parse a web log line (answer)
import re

PATTERN = (
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"'
)


def parse_access(line):
    m = re.search(PATTERN, line)
    if not m:
        return None
    hit = m.groupdict()
    hit["status"] = int(hit["status"])
    return hit


if __name__ == "__main__":
    with open("data/access.log") as f:
        for line in list(f)[:4]:
            print(parse_access(line))
