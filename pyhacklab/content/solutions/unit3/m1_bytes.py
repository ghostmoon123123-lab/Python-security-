# Mission 3.1: Bytes vs text (answer)


def clean_banner(raw):
    return raw.decode(errors="replace").strip()


def to_request(path):
    return f"GET {path} HTTP/1.0\r\n\r\n".encode()


if __name__ == "__main__":
    print(repr(clean_banner(b"220 (vsFTPd 2.3.4)\r\n")))
    print(repr(to_request("/")))
