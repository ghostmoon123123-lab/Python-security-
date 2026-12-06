# Mission 2.4: Parse a web log line
import re

# One web-log line has: IP, two dashes, [time], "METHOD path HTTP/x",
# status, size, "referrer", "user agent". This pattern names each part.
PATTERN = (
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"'
)


def parse_access(line):
    # TODO: return a dict with keys ip, method, path, status, agent
    #       status must be an int. Return None if the line doesn't match.
    return None


if __name__ == "__main__":
    with open("data/access.log") as f:
        for line in list(f)[:4]:
            print(parse_access(line))
