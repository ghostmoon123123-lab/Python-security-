# Mission 1.7: Read a targets file (answer)


def read_targets(path):
    targets = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            targets.append(line)
    return targets


if __name__ == "__main__":
    print(read_targets("data/targets.txt"))
