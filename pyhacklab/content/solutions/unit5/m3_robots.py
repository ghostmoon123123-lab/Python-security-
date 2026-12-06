# Mission 5.3: Read robots.txt (answer)
import requests


def disallowed(base):
    r = requests.get(base + "/robots.txt", timeout=5)
    if r.status_code != 200:
        return []
    paths = []
    for line in r.text.splitlines():
        if line.lower().startswith("disallow:"):
            value = line.split(":", 1)[1].strip()
            if value:
                paths.append(value)
    return paths


if __name__ == "__main__":
    print(disallowed("http://127.0.0.1:40080"))
