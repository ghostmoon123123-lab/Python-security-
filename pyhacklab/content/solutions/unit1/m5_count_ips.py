# Mission 1.5: Count who's knocking (answer)


def count_ips(ips):
    counts = {}
    for ip in ips:
        counts[ip] = counts.get(ip, 0) + 1
    return counts


def repeat_offenders(counts, limit):
    worst = []
    for ip, n in counts.items():
        if n >= limit:
            worst.append(ip)
    return sorted(worst)


attempts = ["203.0.113.50", "192.0.2.77", "203.0.113.50", "203.0.113.50"]
counts = count_ips(attempts)
print(counts)
print(repeat_offenders(counts, 2))
