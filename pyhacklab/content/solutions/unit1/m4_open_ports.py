# Mission 1.4: Keep only the open ports (answer)


def open_low_ports(results):
    keep = []
    for port, state in results:
        if state == "open" and port < 1024:
            keep.append(port)
    return sorted(keep)


def first_open(results):
    for port, state in results:
        if state == "open":
            return port
    return None


scan = [(8180, "open"), (22, "open"), (23, "closed"), (80, "open"), (111, "filtered")]
print(open_low_ports(scan))
print(first_open(scan))
