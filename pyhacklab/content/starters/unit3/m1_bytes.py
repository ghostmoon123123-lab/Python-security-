# Mission 3.1: Bytes vs text


def clean_banner(raw):
    # TODO: raw is bytes from a socket. Return it as a str,
    #       with spaces/\r\n trimmed. Never crash on bad bytes.
    return ""


def to_request(path):
    # TODO: return the BYTES of:  GET <path> HTTP/1.0\r\n\r\n
    return b""


if __name__ == "__main__":
    print(repr(clean_banner(b"220 (vsFTPd 2.3.4)\r\n")))
    print(repr(to_request("/")))
