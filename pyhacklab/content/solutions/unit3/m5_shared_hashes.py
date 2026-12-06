# Mission 3.5: Same hash, same password (answer)
import json


def load_users(path):
    with open(path) as f:
        return json.load(f)


def shared_passwords(users):
    groups = {}
    for u in users:
        groups.setdefault(u["md5"], []).append(u["user"])
    shared = []
    for names in groups.values():
        if len(names) >= 2:
            shared.append(sorted(names))
    return sorted(shared)


if __name__ == "__main__":
    users = load_users("data/users.json")
    for group in shared_passwords(users):
        print("same password:", ", ".join(group))
