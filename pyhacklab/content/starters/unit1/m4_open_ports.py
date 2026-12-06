# Mission 1.4: Keep only the open ports
# results is a list of (port, state) pairs, like a scanner gives you.


def open_low_ports(results):
    # TODO: return the OPEN ports below 1024, smallest first
    return []


def first_open(results):
    # TODO: return the first open port in the list, or None if none are open
    return None


scan = [(8180, "open"), (22, "open"), (23, "closed"), (80, "open"), (111, "filtered")]
print(open_low_ports(scan))
print(first_open(scan))
