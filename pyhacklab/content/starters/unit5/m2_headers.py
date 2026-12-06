# Mission 5.2: Header audit
import requests

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
]


def header_audit(url):
    # TODO: GET the url and return a dict:
    #   "server":     the Server header ("" if missing)
    #   "powered_by": the X-Powered-By header ("" if missing)
    #   "missing":    the SECURITY_HEADERS it doesn't send, sorted
    return {}


if __name__ == "__main__":
    print(header_audit("http://127.0.0.1:40080/"))
    print(header_audit("http://127.0.0.1:40080/secure/"))
