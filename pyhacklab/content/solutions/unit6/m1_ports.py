# Mission 6.1: Parse a port spec (answer)


def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if lo > hi:
                raise ValueError(f"backwards range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"bad port: {port}")
    return sorted(ports)


if __name__ == "__main__":
    print(parse_ports("22,80,8000-8002"))
