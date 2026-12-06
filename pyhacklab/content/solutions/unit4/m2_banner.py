# Mission 4.2: Grab the banner (answer)
import socket


def grab_banner(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            data = s.recv(1024)
    except OSError:
        return ""
    return data.decode(errors="replace").strip()


if __name__ == "__main__":
    for port in [40021, 40022, 40025, 40080]:
        print(port, repr(grab_banner("127.0.0.1", port)))
