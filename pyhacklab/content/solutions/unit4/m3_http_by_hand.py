# Mission 4.3: Speak HTTP by hand (answer)
import socket


def parse_headers(reply):
    headers = {}
    for line in reply.split("\r\n")[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return headers


def server_header(host, port):
    with socket.create_connection((host, port), timeout=3) as s:
        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        reply = s.recv(4096).decode(errors="replace")
    return parse_headers(reply).get("server", "")


if __name__ == "__main__":
    print(server_header("127.0.0.1", 40080))
