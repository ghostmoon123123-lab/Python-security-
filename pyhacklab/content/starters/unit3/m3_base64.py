# Mission 3.3: Base64 is not encryption
import base64


def decode_basic(header):
    # TODO: header looks like "Basic dXNlcjpwYXNz".
    #       Return (user, password). Return None if it doesn't start with "Basic ".
    return None


def make_basic(user, password):
    # TODO: the reverse: return "Basic " + base64 of "user:password"
    return ""


if __name__ == "__main__":
    header = make_basic("analyst", "lab-only")
    print(header)
    print(decode_basic(header))
