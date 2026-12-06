# Mission 1.8: Don't crash on bad input
# parse_port() crashes on bad input. Make it return None instead.
# Valid ports are whole numbers from 1 to 65535.


def parse_port(text):
    port = int(text.strip())
    return port


def parse_all(items):
    # Keep only the valid ports, in order
    good = []
    for item in items:
        good.append(parse_port(item))
    return good


print(parse_all(["22", " 80 ", "ssh", "70000", "", "443"]))
