# Mission 1.2: Pull the IP out of a log line (answer)


def get_ip(line):
    parts = line.split()
    spot = parts.index("from")
    return parts[spot + 1]


def get_port(line):
    parts = line.split()
    spot = parts.index("port")
    return int(parts[spot + 1])


sample = "Failed password for root from 10.9.8.7 port 51122 ssh2"
print(get_ip(sample), get_port(sample))
