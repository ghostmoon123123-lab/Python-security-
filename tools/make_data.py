"""Regenerate the synthetic practice data in data/.

All of it is made up. IPs come from the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) plus the lab's own
192.168.56.0/24, so nothing points at a real system.

    python tools/make_data.py
"""

import hashlib
import io
import json
import random
import struct
import zipfile
import zlib
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"


def auth_log() -> str:
    host = "lab-web01"
    lines = []
    pid = 2100

    def add(ts, msg, p=None):
        lines.append(f"Dec  6 {ts} {host} sshd[{p or pid}]: {msg}")

    add("03:10:02", "Server listening on 0.0.0.0 port 22.")
    pid = 2140
    add("03:11:09", "Failed publickey for kali from 192.168.56.1 port 50120 ssh2: ED25519 SHA256:x9fP2kq")
    add("03:11:15", "Accepted publickey for kali from 192.168.56.1 port 50122 ssh2: RSA SHA256:Qm4b7Zt")
    add("03:11:15", "pam_unix(sshd:session): session opened for user kali(uid=1000) by (uid=0)")

    # 203.0.113.50: a noisy brute-forcer. 8 root + 4 invalid users = 12 failures, never gets in.
    users = ["root", "root", "admin", "root", "test", "root", "guest", "root", "root", "oracle", "root", "root"]
    for i, user in enumerate(users):
        pid = 2200 + i
        port = 40001 + i
        ts = f"03:20:{10 + i * 3:02d}"
        if user == "root":
            add(ts, f"Failed password for root from 203.0.113.50 port {port} ssh2")
        else:
            add(ts, f"Invalid user {user} from 203.0.113.50 port {port}")
            add(ts, f"Failed password for invalid user {user} from 203.0.113.50 port {port} ssh2")
        add(ts, f"Connection closed by authenticating user {user} 203.0.113.50 port {port} [preauth]")

    add("03:24:40", "Did not receive identification string from 198.51.100.200 port 4000", 2290)

    # 192.0.2.77: a real user who mistyped twice, then got in.
    for i in range(2):
        add(f"03:30:0{2 + i * 4}", f"Failed password for dana from 192.0.2.77 port {51001 + i} ssh2", 2301)
    add("03:30:14", "Accepted password for dana from 192.0.2.77 port 51003 ssh2", 2302)
    add("03:30:14", "pam_unix(sshd:session): session opened for user dana(uid=1001) by (uid=0)", 2302)

    # 198.51.100.23: tries 6 made-up users, then logs in as msfadmin. Worth a closer look.
    for i, user in enumerate(["oracle", "postgres", "ubuntu", "pi", "ftpuser", "support"]):
        ts = f"03:41:{5 + i * 7:02d}"
        add(ts, f"Invalid user {user} from 198.51.100.23 port {33001 + i}", 2400 + i)
        add(ts, f"Failed password for invalid user {user} from 198.51.100.23 port {33001 + i} ssh2", 2400 + i)
    add("03:43:30", "Accepted password for msfadmin from 198.51.100.23 port 33007 ssh2", 2410)
    add("03:43:30", "pam_unix(sshd:session): session opened for user msfadmin(uid=1000) by (uid=0)", 2410)
    add("03:58:01", "Received disconnect from 192.0.2.77 port 51003:11: disconnected by user", 2302)
    add("03:58:01", "pam_unix(sshd:session): session closed for user dana", 2302)
    return "\n".join(lines) + "\n"


FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
NIKTO = "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000435)"
GOBUSTER = "gobuster/3.6"
SQLMAP = "sqlmap/1.8#stable (https://sqlmap.org)"


def access_log() -> str:
    events = [
        ("192.0.2.10", "GET", "/", 200, 891, FIREFOX),
        ("192.0.2.10", "GET", "/favicon.ico", 404, 209, FIREFOX),
        ("192.0.2.10", "GET", "/dvwa/login.php", 200, 1523, FIREFOX),
        ("203.0.113.99", "GET", "/", 200, 891, NIKTO),
        ("203.0.113.99", "GET", "/admin.php", 404, 210, NIKTO),
        ("203.0.113.99", "GET", "/backup.zip", 404, 211, NIKTO),
        ("192.0.2.10", "POST", "/dvwa/login.php", 302, 0, FIREFOX),
        ("203.0.113.99", "GET", "/.git/HEAD", 404, 210, NIKTO),
        ("203.0.113.99", "GET", "/phpinfo.php", 200, 48211, NIKTO),
        ("192.0.2.11", "GET", "/mutillidae/", 200, 2240, CHROME),
        ("203.0.113.99", "GET", "/test.php", 404, 209, NIKTO),
        ("203.0.113.99", "GET", "/config.php.bak", 404, 213, NIKTO),
        ("203.0.113.99", "GET", "/server-status", 403, 220, NIKTO),
        ("203.0.113.99", "GET", "/cgi-bin/test-cgi", 404, 216, NIKTO),
        ("192.0.2.10", "GET", "/dvwa/index.php", 200, 4410, FIREFOX),
        ("198.51.100.44", "GET", "/wp-admin/", 404, 210, GOBUSTER),
        ("198.51.100.44", "GET", "/admin/", 403, 220, GOBUSTER),
        ("198.51.100.44", "GET", "/old/", 404, 205, GOBUSTER),
        ("198.51.100.44", "GET", "/secret/", 404, 208, GOBUSTER),
        ("192.0.2.11", "GET", "/mutillidae/index.php?page=home.php", 200, 5120, CHROME),
        ("198.51.100.44", "GET", "/uploads/", 404, 209, GOBUSTER),
        ("198.51.100.44", "GET", "/phpMyAdmin/", 200, 3017, GOBUSTER),
        ("198.51.100.44", "GET", "/db/", 404, 203, GOBUSTER),
        ("198.51.100.44", "GET", "/private/", 404, 209, GOBUSTER),
        ("203.0.113.7", "GET", "/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit", 200, 4602, SQLMAP),
        ("203.0.113.7", "GET", "/dvwa/vulnerabilities/sqli/?id=1%27&Submit=Submit", 200, 1180, SQLMAP),
        ("203.0.113.7", "GET", "/dvwa/vulnerabilities/sqli/?id=1%20AND%201=1&Submit=Submit", 200, 4602, SQLMAP),
        ("192.0.2.66", "GET", "/", 200, 891, FIREFOX),
        ("192.0.2.66", "GET", "/wp-login.php", 404, 211, FIREFOX),
        ("192.0.2.66", "GET", "/.env", 404, 203, FIREFOX),
        ("192.0.2.66", "GET", "/phpmyadmin/", 404, 210, FIREFOX),
        ("192.0.2.66", "GET", "/backup/", 404, 207, FIREFOX),
        ("192.0.2.66", "GET", "/admin.bak", 404, 209, FIREFOX),
        ("192.0.2.11", "GET", "/twiki/", 200, 1290, CHROME),
    ]
    lines = []
    for i, (ip, method, path, status, size, agent) in enumerate(events):
        ts = f"06/Dec/2026:10:{i // 6:02d}:{(i % 6) * 9 + 2:02d} +0000"
        lines.append(f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"')
        if i == 20:  # a TLS handshake sent to the plain-HTTP port: real logs have junk like this
            lines.append(
                f'198.51.100.200 - - [{ts}] "\\x16\\x03\\x01\\x00\\xca\\x01\\x00\\x00\\xc6\\x03\\x03" 400 226 "-" "-"'
            )
    return "\n".join(lines) + "\n"


def targets() -> str:
    return (
        "# Lab targets: host-only network only\n"
        "192.168.56.101\n"
        "\n"
        "   192.168.56.102   \n"
        "# 192.168.56.103 (VM is off)\n"
        "127.0.0.1\n"
    )


NMAP_PORTS = [
    (21, "open", "ftp", "vsftpd", "2.3.4", ""),
    (22, "open", "ssh", "OpenSSH", "4.7p1 Debian 8ubuntu1", "protocol 2.0"),
    (23, "open", "telnet", "Linux telnetd", "", ""),
    (25, "open", "smtp", "Postfix smtpd", "", ""),
    (53, "open", "domain", "ISC BIND", "9.4.2", ""),
    (80, "open", "http", "Apache httpd", "2.2.8", "(Ubuntu) DAV/2"),
    (111, "open", "rpcbind", "", "2", "RPC #100000"),
    (139, "open", "netbios-ssn", "Samba smbd", "3.X - 4.X", "workgroup: WORKGROUP"),
    (445, "open", "netbios-ssn", "Samba smbd", "3.X - 4.X", "workgroup: WORKGROUP"),
    (3306, "open", "mysql", "MySQL", "5.0.51a-3ubuntu5", ""),
    (5432, "open", "postgresql", "PostgreSQL DB", "8.3.0 - 8.3.7", ""),
    (6667, "filtered", "irc", "", "", ""),
    (8180, "open", "http", "Apache Tomcat/Coyote JSP engine", "1.1", ""),
]


def nmap_xml() -> str:
    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        "<!DOCTYPE nmaprun>",
        '<nmaprun scanner="nmap" args="nmap -sV -p 1-10000 -oX nmap_sample.xml 192.168.56.101" '
        'start="1796529600" startstr="Sun Dec  6 10:00:00 2026" version="7.94" xmloutputversion="1.05">',
        '<scaninfo type="syn" protocol="tcp" numservices="10000" services="1-10000"/>',
        '<host starttime="1796529601" endtime="1796529712">',
        '<status state="up" reason="arp-response" reason_ttl="0"/>',
        '<address addr="192.168.56.101" addrtype="ipv4"/>',
        '<address addr="08:00:27:3A:5C:11" addrtype="mac" vendor="Oracle VirtualBox virtual NIC"/>',
        "<hostnames>",
        "</hostnames>",
        "<ports>",
        '<extraports state="closed" count="9987">',
        '<extrareasons reason="reset" count="9987" proto="tcp" ports="1-20,24,26-52"/>',
        "</extraports>",
    ]
    for port, state, name, product, version, extra in NMAP_PORTS:
        reason = "syn-ack" if state == "open" else "no-response"
        attrs = f'name="{name}"'
        if product:
            attrs += f' product="{product}"'
        if version:
            attrs += f' version="{version}"'
        if extra:
            attrs += f' extrainfo="{extra}"'
        method = "probed" if state == "open" else "table"
        out.append(f'<port protocol="tcp" portid="{port}">'
                   f'<state state="{state}" reason="{reason}" reason_ttl="64"/>'
                   f'<service {attrs} method="{method}" conf="10"/></port>')
    out += [
        "</ports>",
        '<times srtt="412" rttvar="160" to="100000"/>',
        "</host>",
        '<runstats><finished time="1796529712" timestr="Sun Dec  6 10:01:52 2026" elapsed="112.35" exit="success"/>',
        '<hosts up="1" down="0" total="1"/>',
        "</runstats>",
        "</nmaprun>",
    ]
    return "\n".join(out) + "\n"


def png_1x1() -> bytes:
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def samples() -> dict:
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        info = zipfile.ZipInfo("notes.txt", date_time=(2026, 12, 6, 10, 0, 0))
        zf.writestr(info, "backup of the meeting notes\n")
    elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x02\x00\x3e\x00" + bytes(range(44))
    return {
        "invoice.pdf": elf,  # the liar: it's a Linux program
        "photo.png": png_1x1(),
        "report.pdf": b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
        "backup.zip": zbuf.getvalue(),
        "notes.txt": b"Pentest notes: check port 8180 again tomorrow.\n",
    }


def downloads() -> dict:
    good = random.Random(42).randbytes(20_000)
    bad = bytearray(good)
    bad[1000] ^= 0x01  # one flipped bit
    other = random.Random(7).randbytes(5_000)
    sums = (
        f"{hashlib.sha256(good).hexdigest()}  scanner-tool.tar.gz\n"
        f"{hashlib.sha256(other).hexdigest()}  wordlists.zip\n"
    )
    return {"scanner-tool.tar.gz": good, "mirror/scanner-tool.tar.gz": bytes(bad), "SHA256SUMS": sums.encode()}


def users() -> str:
    people = [
        ("alice", "Summer2026!"), ("bob", "password1"), ("carol", "c0rrect-h0rse-battery"),
        ("dave", "Summer2026!"), ("erin", "password1"), ("frank", "password1"),
        ("grace", "Tr0ub4dor&3"), ("heidi", "letmein-2026"),
    ]
    rows = [{"user": u, "md5": hashlib.md5(p.encode()).hexdigest()} for u, p in people]
    return json.dumps(rows, indent=2) + "\n"


def main() -> None:
    DATA.mkdir(exist_ok=True)
    (DATA / "auth.log").write_text(auth_log())
    (DATA / "access.log").write_text(access_log())
    (DATA / "targets.txt").write_text(targets())
    (DATA / "nmap_sample.xml").write_text(nmap_xml())
    (DATA / "users.json").write_text(users())
    for name, blob in samples().items():
        path = DATA / "samples" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    for name, blob in downloads().items():
        path = DATA / "downloads" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    print("data/ regenerated")


if __name__ == "__main__":
    main()
