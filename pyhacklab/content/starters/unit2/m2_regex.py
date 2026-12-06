# Mission 2.2: Regex: pull out user, IP and port
import re

PATTERN = r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)"


def parse_failed(line):
    # TODO: return {"user": ..., "ip": ..., "port": <int>}
    #       or None if the line isn't a failed-password line
    return None


def all_failed(path):
    # TODO: return a list of parse_failed() results for every
    #       failed-password line in the file (skip the Nones)
    return []


if __name__ == "__main__":
    for hit in all_failed("data/auth.log")[:5]:
        print(hit)
