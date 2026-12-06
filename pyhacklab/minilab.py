"""The mini-lab: a tiny Metasploitable look-alike on 127.0.0.1.

It gives every networking mission a target that's always there and
always answers the same way, so checks are reliable even when your VM
is off. Once your code works here, [v] in a mission tries it on the VM.

    python pyhack.py minilab      # run it in a terminal, Ctrl-C to stop

Services (all bound to 127.0.0.1 only):
    40021  FTP-style banner
    40022  SSH-style banner
    40025  SMTP-style banner
    40080  HTTP server with a few pages (quiet until you send a request)
"""

from __future__ import annotations

import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
FTP, SSH, SMTP, HTTP = 40021, 40022, 40025, 40080
CLOSED = 40023  # nothing listens here
BANNERS = {
    FTP: b"220 (vsFTPd 2.3.4)\r\n",
    SSH: b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n",
    SMTP: b"220 metasploitable.localdomain ESMTP Postfix (Ubuntu)\r\n",
}
SERVER_HEADER = "Apache/2.2.8 (Ubuntu) DAV/2"
POWERED_BY = "PHP/5.2.4-2ubuntu5.10"
TITLE = "Mini-lab: Metasploitable look-alike"

request_log: list[str] = []  # paths requested from the HTTP service (this process only)


def _page(title: str, body: str) -> str:
    return (
        "<html><head><title>" + title + "</title></head>\n<body>\n"
        + body + "\n</body></html>\n"
    )


HTML = "text/html"
TEXT = "text/plain"
SECURE_HEADERS = {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}

# path -> (status, content type, body, extra headers)
ROUTES: dict[str, tuple[int, str, str, dict]] = {
    "/": (200, HTML, _page(TITLE, """<a name="top"></a><h1>Mini-lab</h1>
<p>Login with msfadmin/msfadmin to get started</p>
<ul>
<li><a href="/twiki/">TWiki</a></li>
<li><a href="/phpMyAdmin/">phpMyAdmin</a></li>
<li><a href="/mutillidae/">Mutillidae</a></li>
<li><a href="/dvwa/">DVWA</a></li>
<li><a href="/dav/">WebDAV</a></li>
</ul>
<a href="#top">Back to top</a> | <a href="mailto:admin@lab.local">Contact</a>
<p><a href="http://example.com/">An outside link. A good crawler never follows this.</a></p>"""), {}),
    "/twiki/": (200, HTML, _page("TWiki", '<a href="bin/view/Main/WebHome">Main web</a> <a href="/">Home</a>'), {}),
    "/twiki/bin/view/Main/WebHome": (200, HTML, _page("WebHome - TWiki", '<a href="/twiki/">TWiki</a>'), {}),
    "/phpMyAdmin/": (200, HTML, _page("phpMyAdmin", "<p>Welcome to phpMyAdmin</p>"), {}),
    "/mutillidae/": (200, HTML, _page("Mutillidae", """<a href="index.php?page=home.php">Home</a>
<a href="index.php?page=login.php">Login</a>
<a href="set-up-database.php">Reset DB</a>"""), {}),
    "/mutillidae/index.php?page=home.php": (200, HTML, _page("Mutillidae: Home", '<a href="index.php?page=login.php">Login</a>'), {}),
    "/mutillidae/index.php?page=login.php": (200, HTML, _page("Mutillidae: Login", '<form method="post"><input name="username"></form>'), {}),
    "/mutillidae/set-up-database.php": (200, HTML, _page("Reset", "<p>Database reset! (A crawler just wiped the app.)</p>"), {}),
    "/dvwa/": (200, HTML, _page("DVWA", """<a href="login.php">Login</a>
<a href="about.php">About</a>
<a href="logout.php">Logout</a>"""), {}),
    "/dvwa/login.php": (200, HTML, _page("Login :: DVWA", '<form method="post"><input name="username"></form>'), {}),
    "/dvwa/about.php": (200, HTML, _page("About :: DVWA", '<a href="/dvwa/missing.php">Old page</a> <a href="/dvwa/">Back</a>'), {}),
    "/dvwa/logout.php": (200, HTML, _page("Logged out", "<p>You were logged out. (A crawler did that.)</p>"), {}),
    "/dav/": (200, HTML, _page("Index of /dav", '<a href="notes.txt">notes.txt</a> <a href="/">Parent Directory</a>'), {}),
    "/dav/notes.txt": (200, TEXT, "todo: remove test account before go-live\n", {}),
    "/robots.txt": (200, TEXT, """# Mini-lab robots.txt
User-agent: *
Disallow: /admin/
Disallow: /backup/
disallow: /dvwa/config/

User-agent: Googlebot
Disallow:
""", {}),
    "/admin/": (403, HTML, _page("403 Forbidden", "<h1>Forbidden</h1>"), {}),
    "/old-index.html": (301, HTML, _page("Moved", '<a href="/">moved</a>'), {"Location": "/"}),
    "/secure/": (200, HTML, _page("Hardened page", "<p>This page sends some security headers.</p>"), SECURE_HEADERS),
}
NOT_FOUND = (404, HTML, _page("404 Not Found", "<h1>Not Found</h1>"), {})


class _HTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def version_string(self) -> str:
        return SERVER_HEADER

    def log_message(self, *args) -> None:  # keep the terminal quiet
        pass

    def _route(self):
        request_log.append(self.path)
        if self.path in ROUTES:
            return ROUTES[self.path]
        return ROUTES.get(self.path.split("?", 1)[0], NOT_FOUND)

    def _respond(self, with_body: bool) -> None:
        status, ctype, body, extra = self._route()
        data = body.encode()
        self.send_response(status)
        if not self.path.startswith("/secure/"):
            self.send_header("X-Powered-By", POWERED_BY)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for name, value in extra.items():
            self.send_header(name, value)
        self.end_headers()
        if with_body:
            self.wfile.write(data)

    def do_GET(self) -> None:
        self._respond(True)

    def do_HEAD(self) -> None:
        self._respond(False)

    def do_POST(self) -> None:
        self._respond(True)


class _BannerHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(3)
        try:
            self.request.sendall(self.server.banner)
            if self.request.recv(1024):
                self.request.sendall(b"500 Unknown command.\r\n")
        except OSError:
            pass


class _BannerServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, banner: bytes):
        self.banner = banner
        super().__init__((HOST, port), _BannerHandler)


class _WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MiniLab:
    """Start/stop all mini-lab services in background threads."""

    def __init__(self):
        self.servers = []
        self.started = False
        self.external = False  # True if another process already runs it

    def start(self) -> "MiniLab":
        try:
            for port, banner in BANNERS.items():
                self.servers.append(_BannerServer(port, banner))
            self.servers.append(_WebServer((HOST, HTTP), _HTTPHandler))
        except OSError as err:
            self.stop()
            if is_running():
                self.external = True
                return self
            raise RuntimeError(
                f"mini-lab can't start: a port in 40021-40080 is taken by another program ({err})"
            ) from err
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.started = True
        return self

    def stop(self) -> None:
        for server in self.servers:
            if self.started:
                server.shutdown()
            server.server_close()
        self.servers = []
        self.started = False

    @property
    def running(self) -> bool:
        return bool(self.servers) or self.external


def is_running() -> bool:
    """True if something on 40022 answers with the mini-lab's SSH banner."""
    try:
        with socket.create_connection((HOST, SSH), timeout=1) as sock:
            return sock.recv(64).startswith(BANNERS[SSH][:20])
    except OSError:
        return False


def main() -> None:
    lab = MiniLab().start()
    if lab.external:
        print("The mini-lab is already running in another terminal.")
        return
    print("Mini-lab running on 127.0.0.1:")
    print(f"  {FTP} ftp   {SSH} ssh   {SMTP} smtp   {HTTP} http   ({CLOSED} is closed)")
    print("Press Ctrl-C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        lab.stop()


if __name__ == "__main__":
    main()
