# Mission 1.8: Don't crash on bad input (answer)


def parse_port(text):
    try:
        port = int(text.strip())
    except ValueError:
        return None
    if 1 <= port <= 65535:
        return port
    return None


def parse_all(items):
    # Keep only the valid ports, in order
    good = []
    for item in items:
        port = parse_port(item)
        if port is not None:
            good.append(port)
    return good


print(parse_all(["22", " 80 ", "ssh", "70000", "", "443"]))
