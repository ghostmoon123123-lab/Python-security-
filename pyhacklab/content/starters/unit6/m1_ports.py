# Mission 6.1: Parse a port spec


def parse_ports(spec):
    # TODO: "22,80,8000-8002" -> [22, 80, 8000, 8001, 8002]
    #   - split on commas, strip spaces
    #   - "a-b" means every port from a to b (including b)
    #   - return a sorted list with no duplicates
    #   - raise ValueError for anything that isn't a port from 1 to 65535,
    #     or a backwards range like "100-90"
    return []


if __name__ == "__main__":
    print(parse_ports("22,80,8000-8002"))
