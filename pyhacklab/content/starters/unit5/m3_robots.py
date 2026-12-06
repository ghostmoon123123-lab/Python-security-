# Mission 5.3: Read robots.txt
import requests


def disallowed(base):
    # TODO: GET base + "/robots.txt". If the status isn't 200, return [].
    #       Return the path from every "Disallow:" line, in order.
    #       Ignore case ("disallow:" counts) and skip empty values.
    return []


if __name__ == "__main__":
    print(disallowed("http://127.0.0.1:40080"))
