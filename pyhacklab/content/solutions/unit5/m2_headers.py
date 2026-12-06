# Mission 5.2: Header audit (answer)
import requests

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
]


def header_audit(url):
    r = requests.get(url, timeout=5)
    missing = [h for h in SECURITY_HEADERS if h not in r.headers]
    return {
        "server": r.headers.get("Server", ""),
        "powered_by": r.headers.get("X-Powered-By", ""),
        "missing": sorted(missing),
    }


if __name__ == "__main__":
    print(header_audit("http://127.0.0.1:40080/"))
    print(header_audit("http://127.0.0.1:40080/secure/"))
