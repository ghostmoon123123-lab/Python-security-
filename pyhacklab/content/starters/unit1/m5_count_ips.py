# Mission 1.5: Count who's knocking


def count_ips(ips):
    # TODO: return a dict of ip -> how many times it appears in ips
    return {}


def repeat_offenders(counts, limit):
    # TODO: return a list of IPs whose count is >= limit, sorted
    return []


attempts = ["203.0.113.50", "192.0.2.77", "203.0.113.50", "203.0.113.50"]
counts = count_ips(attempts)
print(counts)
print(repeat_offenders(counts, 2))
