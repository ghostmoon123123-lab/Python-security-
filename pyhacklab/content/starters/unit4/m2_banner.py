# Mission 4.2: Grab the banner
import socket


def grab_banner(host, port, timeout=2.0):
    # TODO: connect, read up to 1024 bytes, return them decoded and stripped.
    #       Return "" if nothing arrives in time or the connection fails.
    return ""


if __name__ == "__main__":
    for port in [40021, 40022, 40025, 40080]:
        print(port, repr(grab_banner("127.0.0.1", port)))
