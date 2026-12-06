# Mission 2.1: Grab the failed logins (answer)


def failed_lines(path):
    hits = []
    with open(path) as f:
        for line in f:
            if "Failed password" in line:
                hits.append(line.rstrip())
    return hits


if __name__ == "__main__":
    lines = failed_lines("data/auth.log")
    print(len(lines), "failed logins")
    for line in lines[:3]:
        print(line)
