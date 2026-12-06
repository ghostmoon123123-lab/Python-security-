# Mission 4.1: Is the port open?
# Mini-lab ports: 40021 ftp, 40022 ssh, 40025 smtp, 40080 http. 40023 is closed.
# To run this file yourself, start the mini-lab first ([m] on the home screen).
import socket


def is_open(host, port, timeout=1.0):
    # TODO: return True if a TCP connection to (host, port) works,
    #       False if it fails for any network reason
    return False


if __name__ == "__main__":
    for port in [40021, 40022, 40023, 40080]:
        print(port, is_open("127.0.0.1", port))
