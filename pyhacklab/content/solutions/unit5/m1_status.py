# Mission 5.1: Status codes (answer)
import requests

LAB = "http://127.0.0.1:40080"


def probe(base, paths):
    results = {}
    for path in paths:
        r = requests.get(base + path, timeout=5, allow_redirects=False)
        results[path] = r.status_code
    return results


def interesting(results):
    return sorted(path for path, code in results.items() if code != 404)


if __name__ == "__main__":
    results = probe(LAB, ["/", "/admin/", "/old-index.html", "/nope", "/robots.txt"])
    for path, code in results.items():
        print(f"{code}  {path}")
    print("worth a look:", interesting(results))
