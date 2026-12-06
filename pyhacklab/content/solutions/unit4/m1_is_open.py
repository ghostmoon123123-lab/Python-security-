# Mission 4.1: Is the port open? (answer)
import socket


def is_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


if __name__ == "__main__":
    for port in [40021, 40022, 40023, 40080]:
        print(port, is_open("127.0.0.1", port))
