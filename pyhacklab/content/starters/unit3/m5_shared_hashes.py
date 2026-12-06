# Mission 3.5: Same hash, same password
import json


def load_users(path):
    # TODO: return the list of users from the JSON file
    return []


def shared_passwords(users):
    # TODO: group users by their "md5" value. Return a list of the
    #       groups with 2+ users. Sort each group, then sort the list.
    #       Example result: [["alice", "dave"], ["bob", "erin", "frank"]]
    return []


if __name__ == "__main__":
    users = load_users("data/users.json")
    for group in shared_passwords(users):
        print("same password:", ", ".join(group))
