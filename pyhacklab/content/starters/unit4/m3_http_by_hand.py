# Mission 4.3: Speak HTTP by hand
import socket


def parse_headers(reply):
    # TODO: reply is a whole HTTP response as a str. Skip the first line
    #       (HTTP/1.0 200 OK) and return a dict of header name -> value.
    #       Make names lower-case: "Server" becomes "server".
    return {}


def server_header(host, port):
    # TODO: connect, send a HEAD request, read the reply,
    #       return the Server header's value ("" if there isn't one)
    return ""


if __name__ == "__main__":
    print(server_header("127.0.0.1", 40080))
