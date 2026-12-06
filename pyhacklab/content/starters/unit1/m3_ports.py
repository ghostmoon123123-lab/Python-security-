# Mission 1.3: Fix the port summary
# This file has 3 bugs. Press [c] to check, read the error,
# fix ONE thing, and check again.


def port_summary(ports):
    # Return (how many ports, lowest port, highest port)
    ordered = sorted(ports)
    how_many = len(ordered)
    lowest = ordered[1]
    highest = ordered[how_many]
    return how_many, lowest, highest


def is_web_open(ports):
    # True if 80 or 443 is in the list
    return 80 in ports or 443 in port


found = [8180, 22, 21, 80, 3306]
print(port_summary(found))
print(is_web_open(found))
