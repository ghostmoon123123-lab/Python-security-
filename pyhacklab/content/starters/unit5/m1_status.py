# Mission 5.1: Status codes
import requests

LAB = "http://127.0.0.1:40080"


def probe(base, paths):
    # TODO: request base + path for each path (don't follow redirects).
    #       Return a dict of path -> status code.
    return {}


def interesting(results):
    # TODO: return the paths whose status is NOT 404, sorted
    return []


if __name__ == "__main__":
    results = probe(LAB, ["/", "/admin/", "/old-index.html", "/nope", "/robots.txt"])
    for path, code in results.items():
        print(f"{code}  {path}")
    print("worth a look:", interesting(results))
