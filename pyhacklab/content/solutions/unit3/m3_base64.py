# Mission 3.3: Base64 is not encryption (answer)
import base64


def decode_basic(header):
    if not header.startswith("Basic "):
        return None
    token = header[len("Basic "):]
    plain = base64.b64decode(token).decode()
    user, password = plain.split(":", 1)
    return user, password


def make_basic(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return "Basic " + token


if __name__ == "__main__":
    header = make_basic("analyst", "lab-only")
    print(header)
    print(decode_basic(header))
