"""Unit 4: Networking with sockets."""

import time

from ..model import Drill, Mission, Question, Quiz, Unit

LAB = "127.0.0.1"
VM_PORTS = [21, 22, 23, 25, 53, 80, 111, 139, 445, 3306, 5432, 8180]
NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 111: "rpcbind",
         139: "netbios", 445: "smb", 512: "rexec", 513: "rlogin", 514: "rsh", 1099: "java-rmi",
         2049: "nfs", 2121: "ftp", 3306: "mysql", 5432: "postgres", 5900: "vnc", 6000: "x11",
         6667: "irc", 8009: "ajp", 8180: "http"}
UNIT_INTRO = ("Checks run against the mini-lab on 127.0.0.1 (started for you). "
              "Once a mission passes, [v] runs your code against your VM.")

# --------------------------------------------------------------------- 4.1

def check_4_1(t):
    t.load()
    up = t.call("is_open", LAB, 40022)
    t.check(up is True, "is_open(lab, 40022) is True (ssh)", f"got {up!r}")
    t.equal(t.call("is_open", LAB, 40080), True, "is_open(lab, 40080) (http)")
    t.equal(t.call("is_open", LAB, 40023), False, "is_open(lab, 40023) is False (closed)")


def vm_4_1(t, target):
    t.load()
    for port in VM_PORTS:
        state = "open" if t.call("is_open", target, port) else "closed"
        t.say(f"{port:>5}  {NAMES.get(port, ''):<9} {state}")


M4_1 = Mission(
    id="4.1", title="Is the port open?", concept="sockets + timeouts", minilab=True,
    why="Port scanning is just trying to connect. If the connection works, something is listening.",
    example=[
        ("import socket", ""),
        ("try:", ""),
        ('    s = socket.create_connection(("127.0.0.1", 40022), timeout=2)',
         "Try a TCP connection to (host, port). Give up after 2 seconds."),
        ('    print("open")', "Got here? The connection worked."),
        ("    s.close()", "Always hang up when you're done."),
        ("except OSError:", "Refused, timed out, unreachable: all are OSError."),
        ('    print("closed")', ""),
    ],
    task=[
        "is_open(host, port, timeout=1.0): True if a TCP connection works, else False.",
        "Mini-lab: 40022 and 40080 are open, 40023 is closed.",
    ],
    file="unit4/m1_is_open.py",
    check=check_4_1,
    hints=(
        "Put the example in the function. Return True where it printed open, False where it printed closed. Pass timeout along.",
        "try:\n    with socket.create_connection((host, port), timeout=timeout):\n        return True\nexcept OSError:\n    return False",
    ),
    learned="A TCP connect is the simplest scan. Always set a timeout, and catch OSError.",
    vm=vm_4_1, vm_note="Checks 12 common Metasploitable ports with your is_open().",
    run_it="python workspace/unit4/m1_is_open.py",
)

# --------------------------------------------------------------------- 4.2

def check_4_2(t):
    t.load()
    t.equal(t.call("grab_banner", LAB, 40021), "220 (vsFTPd 2.3.4)", "grab_banner(lab, 40021)")
    t.equal(t.call("grab_banner", LAB, 40022), "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", "grab_banner(lab, 40022)")
    got, secs = t.timed(lambda: t.call("grab_banner", LAB, 40080, 1.0))
    t.check(got == "" and secs < 3, 'grab_banner(lab, 40080) gives "" (HTTP is quiet)',
            f"got {got!r} after {secs:.1f}s. Catch the timeout and return \"\".")
    t.equal(t.call("grab_banner", LAB, 40023), "", "grab_banner(lab, 40023) on a closed port")


def vm_4_2(t, target):
    t.load()
    for port in [21, 22, 23, 25, 80, 3306, 5432]:
        banner = t.call("grab_banner", target, port, 2.0)
        t.say(f"{port:>5}  {banner[:70] or '(no banner)'}")


M4_2 = Mission(
    id="4.2", title="Grab the banner", concept="recv + decode", minilab=True,
    why="Many services say hello first, with their name and version. The version is what you look up next.",
    example=[
        ("import socket", ""),
        ('with socket.create_connection(("127.0.0.1", 40021), timeout=2) as s:', "`with` closes the socket for you."),
        ("    data = s.recv(1024)", "Wait for up to 1024 bytes. Returns bytes."),
        ("print(data)", "b'220 (vsFTPd 2.3.4)\\r\\n'"),
        ('print(data.decode(errors="replace").strip())', "Decode and strip, like 3.1."),
    ],
    task=[
        "grab_banner(host, port, timeout=2.0): return the banner as clean text.",
        'Return "" if nothing arrives in time or the connection fails.',
        "HTTP (40080) waits for YOU to speak first, so it must give \"\", not hang.",
    ],
    file="unit4/m2_banner.py",
    check=check_4_2,
    hints=(
        "The timeout covers recv() too. A timeout is an OSError, so one try/except OSError handles closed AND silent ports.",
        "try:\n    with socket.create_connection((host, port), timeout=timeout) as s:\n        data = s.recv(1024)\n"
        "except OSError:\n    return \"\"\nreturn data.decode(errors=\"replace\").strip()",
    ),
    learned="Banners reveal software and versions. Timeouts stop silent services from freezing you.",
    vm=vm_4_2, vm_note="Grabs banners from 7 ports with your grab_banner().",
    run_it="python workspace/unit4/m2_banner.py",
)

# --------------------------------------------------------------------- 4.D5

D4_1 = Drill(
    id="4.D5", title="Find the bug", concept="connect_ex",
    code="""import socket

def is_open(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    result = s.connect_ex((host, port))
    s.close()
    if result:
        return True
    return False""",
    question="This reports open ports as closed, and closed ports as open.\nWhich line is wrong? (type a line number)",
    answer_lines={8},
    explain="connect_ex() returns an error code, and 0 means 'no error': the port is open. "
            "0 is falsy, so `if result:` is backwards. Use  return result == 0",
    fixed="    return result == 0",
    hints=("What number does connect_ex() return when the connection works?", "0 means success. Is 0 True or False in an if?"),
)

# --------------------------------------------------------------------- 4.3

RAW = ("HTTP/1.0 200 OK\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\n"
       "Date: Sun, 06 Dec 2026 10:00:00 GMT\r\nContent-Type: text/html\r\n\r\n")


def check_4_3(t):
    t.load()
    t.equal(t.call("parse_headers", RAW),
            {"server": "Apache/2.2.8 (Ubuntu) DAV/2", "date": "Sun, 06 Dec 2026 10:00:00 GMT", "content-type": "text/html"},
            "parse_headers(sample reply)")
    t.equal(t.call("parse_headers", "HTTP/1.0 404 Not Found\r\n\r\n"), {}, "parse_headers(reply with no headers)")
    t.equal(t.call("server_header", LAB, 40080), "Apache/2.2.8 (Ubuntu) DAV/2", "server_header(lab, 40080)")


def vm_4_3(t, target):
    t.load()
    for port in [80, 8180]:
        value, err = t.soft_call("server_header", target, port)
        t.say(f"{port:>5}  Server: {value or err or '(none)'}")


M4_3 = Mission(
    id="4.3", title="Speak HTTP by hand", concept="sendall + parsing", minilab=True,
    why="Web servers stay quiet until you ask. Sending a raw request shows what curl does, and the Server header names the software.",
    example=[
        ("import socket", ""),
        ('with socket.create_connection(("127.0.0.1", 40080), timeout=2) as s:', ""),
        ('    s.sendall(b"HEAD / HTTP/1.0\\r\\n\\r\\n")', "Send the request. HEAD = headers only. A blank line ends it."),
        ("    reply = s.recv(4096).decode(errors=\"replace\")", ""),
        ('for line in reply.split("\\r\\n"):', "HTTP lines end with \\r\\n."),
        ("    print(line)", "First the status line, then 'Name: value' headers."),
    ],
    task=[
        "parse_headers(reply): skip the first line; return {lower-case name: value}.",
        'server_header(host, port): send HEAD, parse, return the "server" value ("" if none).',
        "Header values can contain ':' (look at Date), so split at the first one only.",
    ],
    file="unit4/m3_http_by_hand.py",
    check=check_4_3,
    hints=(
        'reply.split("\\r\\n")[1:] skips the status line. For each line with ":" in it, line.split(":", 1).',
        'In server_header, after reading the reply:  return parse_headers(reply).get("server", "")',
    ),
    learned="HTTP is just text over a socket. Splitting a fiddly job into a pure parse function makes it easy to test.",
    vm=vm_4_3, vm_note="Asks ports 80 and 8180 for their Server header.",
    run_it="python workspace/unit4/m3_http_by_hand.py",
)

# --------------------------------------------------------------------- 4.4

def check_4_4(t):
    t.load()
    t.equal(t.call("scan", LAB, list(range(40015, 40030))), [40021, 40022, 40025], "scan(lab, 40015-40029)")
    t.equal(t.call("scan", LAB, [40080, 40023]), [40080], "scan(lab, [40080, 40023])")

    def slow_is_open(host, port, timeout=0.5):  # pretend every port takes 0.3 s
        time.sleep(0.3)
        return port in (5, 7)

    real = t.mod.is_open
    t.mod.is_open = slow_is_open
    try:
        got, secs = t.timed(lambda: t.call("scan", LAB, list(range(1, 21))))
    finally:
        t.mod.is_open = real
    t.equal(got, [5, 7], "scan() with 20 slow ports finds the right ones")
    t.check(secs < 2.0, f"20 slow ports took {secs:.1f}s: threads are working",
            f"{secs:.1f}s means one port at a time (20 x 0.3s = 6s). Use ThreadPoolExecutor.")


def vm_4_4(t, target):
    t.load()
    found, secs = t.timed(lambda: t.call("scan", target, list(range(1, 1025))))
    t.say(f"Scanned 1-1024 in {secs:.1f}s. {len(found)} open:")
    for port in found:
        t.say(f"{port:>5}  {NAMES.get(port, '?')}")


M4_4 = Mission(
    id="4.4", title="Threaded port scanner", concept="ThreadPoolExecutor", minilab=True, timeout=40,
    why="Checking 1,000 ports one at a time is slow, because each silent port eats a whole timeout. Threads wait on many at once.",
    example=[
        ("import time", ""),
        ("from concurrent.futures import ThreadPoolExecutor", ""),
        ("def slow_check(port):", "Pretend each check takes 0.5 s, like a timeout."),
        ("    time.sleep(0.5)", ""),
        ("    return port, port % 2 == 0", ""),
        ("start = time.perf_counter()", "A stopwatch."),
        ("with ThreadPoolExecutor(max_workers=10) as pool:", "A pool of 10 worker threads."),
        ("    results = list(pool.map(slow_check, range(10)))",
         "map() runs slow_check on each port, spread over the workers. Results come back in order."),
        ("print(results)", ""),
        ('print(f"{time.perf_counter() - start:.1f}s")', "About 0.5 s, not 5 s: they all waited together."),
    ],
    task=[
        "scan(host, ports, workers=100, timeout=0.5): return the open ports, sorted.",
        "Use is_open() (given) inside a ThreadPoolExecutor.",
        "pool.map() calls a function with ONE argument, so wrap is_open in a small helper.",
    ],
    file="unit4/m4_threaded_scan.py",
    check=check_4_4,
    hints=(
        "Write def check(port): return port, is_open(host, port, timeout)  inside scan(), then pool.map(check, ports).",
        "with ThreadPoolExecutor(max_workers=workers) as pool:\n    results = pool.map(check, ports)\n"
        "return sorted(port for port, up in results if up)",
    ),
    learned="Network work is mostly waiting. Threads overlap the waiting, so scans finish in a fraction of the time.",
    vm=vm_4_4, vm_note="Scans ports 1-1024 with your scan().", vm_timeout=180,
    run_it="python workspace/unit4/m4_threaded_scan.py",
)

Q4 = Quiz(id="4.Q", title="Unit 4 quiz", questions=[
    Question("connect_ex() returns 0. The port is...", ["closed", "open (0 means no error)", "timed out"], 1,
             "It returns an error number. 0 is 'no error'."),
    Question("Why give every socket a timeout?", ["It makes the CPU faster", "So a silent port can't hang your scanner", "UDP needs it"], 1,
             "Without one, recv() or connect() can wait for minutes."),
    Question("You connect to port 80 and recv() just waits. Why?",
             ["The port is closed", "HTTP waits for the client to send a request first", "The banner is too big"], 1,
             "Send a request (like HEAD / HTTP/1.0) and then read."),
    Question('s.sendall("HEAD / HTTP/1.0\\r\\n\\r\\n") fails. Why?', ['It needs bytes: b"..." or .encode()', "HEAD isn't real", "No port given"], 0,
             "Sockets send bytes, not str."),
    Question("Why does a thread pool speed up a scan?", ["More maths per second", "Many ports can be waited on at once", "It skips closed ports"], 1,
             "Scanning is waiting, and threads let the waits overlap."),
])

UNIT = Unit(number=4, title="Networking", intro=UNIT_INTRO, steps=[M4_1, M4_2, D4_1, M4_3, M4_4, Q4])
