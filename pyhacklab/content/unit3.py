"""Unit 3: Encoding and hashing."""

import base64
import hashlib

from ..model import Drill, Mission, Question, Quiz, Unit

# --------------------------------------------------------------------- 3.1

def check_3_1(t):
    t.load()
    t.equal(t.call("clean_banner", b"220 (vsFTPd 2.3.4)\r\n"), "220 (vsFTPd 2.3.4)", "clean_banner(FTP banner)")
    t.equal(t.call("clean_banner", b"SSH-2.0-OpenSSH_4.7p1\n"), "SSH-2.0-OpenSSH_4.7p1", "clean_banner(SSH banner)")
    t.equal(t.call("clean_banner", b"\xff\xfeHi\r\n"), "\ufffd\ufffdHi", "clean_banner(bad bytes) doesn't crash")
    t.equal(t.call("clean_banner", b""), "", "clean_banner(b'')")
    req = t.call("to_request", "/")
    t.check(isinstance(req, bytes), "to_request() returns bytes", f"got {type(req).__name__}. Call .encode() on the string.")
    t.equal(req, b"GET / HTTP/1.0\r\n\r\n", 'to_request("/")')
    t.equal(t.call("to_request", "/robots.txt"), b"GET /robots.txt HTTP/1.0\r\n\r\n", 'to_request("/robots.txt")')


M3_1 = Mission(
    id="3.1", title="Bytes vs text", concept="bytes, decode, encode",
    why="Sockets send and receive bytes, not text. Every banner you grab in Unit 4 arrives as bytes you must decode.",
    example=[
        ('raw = b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\\r\\n"', 'b"..." is bytes: raw numbers 0-255, shown as text where possible.'),
        ("print(raw[0])", "Indexing bytes gives a number: 83, the code for 'S'."),
        ("text = raw.decode()", "decode() turns bytes into str (UTF-8 by default)."),
        ("print(repr(text.strip()))", "strip() also removes \\r\\n."),
        ('wire = "HEAD / HTTP/1.0\\r\\n\\r\\n".encode()', "encode() turns str into bytes, ready to send."),
        ("print(wire)", ""),
        ('bad = b"caf\\xe9"', "Not valid UTF-8 (an old Latin-1 byte)."),
        ('print(bad.decode(errors="replace"))', 'errors="replace" swaps bad bytes for \ufffd instead of crashing.'),
    ],
    task=[
        "clean_banner(raw): bytes in, trimmed str out. Never crash on bad bytes.",
        "to_request(path): return the bytes of  GET <path> HTTP/1.0\\r\\n\\r\\n",
    ],
    file="unit3/m1_bytes.py",
    check=check_3_1,
    hints=(
        "Both are one line. clean_banner chains .decode(...) and .strip(). to_request builds an f-string, then .encode().",
        'return raw.decode(errors="replace").strip()\nreturn f"GET {path} HTTP/1.0\\r\\n\\r\\n".encode()',
    ),
    learned="Network data is bytes. decode() to read it, encode() to send it, errors='replace' to survive junk.",
    run_it="python workspace/unit3/m1_bytes.py",
)

# --------------------------------------------------------------------- 3.2

SAMPLES = {"invoice.pdf": "elf", "photo.png": "png", "report.pdf": "pdf", "backup.zip": "zip", "notes.txt": "unknown"}


def check_3_2(t):
    t.load()
    for name, kind in SAMPLES.items():
        t.equal(t.call("real_type", f"data/samples/{name}"), kind, f"real_type({name})")
    t.equal(t.call("hex_head", "data/samples/invoice.pdf"), "7f 45 4c 46", "hex_head(invoice.pdf)")
    t.equal(t.call("hex_head", "data/samples/photo.png", 2), "89 50", "hex_head(photo.png, 2)")
    liars = [n for n, k in SAMPLES.items() if k != "unknown" and not n.endswith("." + k)]
    t.show_text("Finding", "\n".join(f"{n} claims to be .{n.rsplit('.', 1)[1]} but is really: {SAMPLES[n]}" for n in liars))


M3_2 = Mission(
    id="3.2", title="Magic bytes: extensions lie", concept="binary files + hex",
    why="A file named invoice.pdf can be a Linux program. The first few 'magic bytes' say what a file really is.",
    example=[
        ('with open("data/samples/photo.png", "rb") as f:', '"rb" = read bytes. Binary files must be opened this way.'),
        ("    head = f.read(8)", "Read just the first 8 bytes."),
        ("print(head)", "b'\\x89PNG\\r\\n\\x1a\\n'"),
        ('print(head.hex(" "))', "Hex: two digits per byte. 89 50 4e 47 ..."),
        ('print(head.startswith(b"\\x89PNG"))', "Compare bytes with bytes: True"),
        ('print(bytes.fromhex("7f454c46"))', "Hex text back to bytes: b'\\x7fELF'. Linux programs start like this."),
    ],
    task=[
        'real_type(path): return "elf", "png", "pdf", "zip" (from MAGIC) or "unknown".',
        'hex_head(path, n=4): first n bytes as hex, like "7f 45 4c 46".',
    ],
    file="unit3/m2_magic.py",
    check=check_3_2,
    hints=(
        "Open with \"rb\", read a few bytes, then loop over MAGIC.items() and use startswith().",
        "for magic, kind in MAGIC.items():\n    if head.startswith(magic):\n        return kind\nreturn \"unknown\"",
    ),
    learned="Trust the bytes, not the name. Open binary files with \"rb\"; .hex() shows them readably.",
    run_it="python workspace/unit3/m2_magic.py",
)

# --------------------------------------------------------------------- 3.3

def check_3_3(t):
    t.load()
    header = "Basic " + base64.b64encode(b"analyst:pa:ss").decode()
    t.equal(t.call("decode_basic", header), ("analyst", "pa:ss"), "decode_basic(): password with a ':' in it")
    t.equal(t.call("decode_basic", "Bearer abc123"), None, "decode_basic('Bearer ...') is None")
    t.equal(t.call("make_basic", "a", "b"), "Basic YTpi", 'make_basic("a", "b")')
    made = t.call("make_basic", "tester", "lab-only")
    t.equal(t.call("decode_basic", made), ("tester", "lab-only"), "round trip: decode_basic(make_basic(...))")


M3_3 = Mission(
    id="3.3", title="Base64 is not encryption", concept="base64",
    why="HTTP Basic Auth sends 'user:password' in base64. Anyone who sees the traffic can read it. Encoding hides nothing.",
    example=[
        ("import base64", ""),
        ('token = base64.b64encode(b"guest:guest")', "Bytes in, base64 bytes out."),
        ("print(token)", "b'Z3Vlc3Q6Z3Vlc3Q='"),
        ("plain = base64.b64decode(token)", "And straight back. No key, no secret."),
        ("print(plain.decode())", "guest:guest"),
        ('user, pw = "guest:pa:ss".split(":", 1)', "split(\":\", 1) splits at the FIRST colon only. Passwords can contain ':'."),
        ("print(user, pw)", "guest pa:ss"),
    ],
    task=[
        'decode_basic(header): "Basic <base64>" in, (user, password) out. None if not "Basic ".',
        'make_basic(user, password): the reverse, returning "Basic <base64>".',
    ],
    file="unit3/m3_base64.py",
    check=check_3_3,
    hints=(
        'Cut off "Basic " with slicing: header[6:]. b64decode gives bytes: .decode() them before split(":", 1).',
        'token = base64.b64encode(f"{user}:{password}".encode()).decode()\nreturn "Basic " + token',
    ),
    learned="base64 is a costume, not a lock. Anyone can decode it, so never treat it as protection.",
    run_it="python workspace/unit3/m3_base64.py",
)

D3_1 = Drill(
    id="3.D4", title="Is it encrypted?", concept="encoding vs encryption",
    code='''import base64

def store_password(db, user, password):
    secret = base64.b64encode(password.encode()).decode()
    db[user] = secret''',
    question='A teammate says: "passwords are encrypted in our database." Are they?',
    choices=[
        "Yes. base64 is a kind of encryption.",
        "No. Anyone can base64-decode them. It's plain text in a costume.",
        "Yes, because .encode() is called on the password.",
    ],
    answer=1,
    explain="base64 has no key. b64decode() undoes it instantly. Passwords should be stored with a salted, "
            "slow hash (like hashlib.scrypt or pbkdf2_hmac), which you'll meet in 3.5.",
    hints=("Is there a key or secret anywhere in this code?", "What does base64.b64decode(secret) give back?"),
)

# --------------------------------------------------------------------- 3.4

def check_3_4(t):
    t.load()
    tool = "data/downloads/scanner-tool.tar.gz"
    with open(tool, "rb") as f:
        want = hashlib.sha256(f.read()).hexdigest()
    t.equal(t.call("sha256_file", tool), want, "sha256_file(scanner-tool.tar.gz)")
    sums = "data/downloads/SHA256SUMS"
    t.equal(t.call("verify", tool, sums), True, "verify(the real download)")
    t.equal(t.call("verify", "data/downloads/mirror/scanner-tool.tar.gz", sums), False,
            "verify(the mirror's copy): one flipped bit")
    t.equal(t.call("verify", "data/samples/notes.txt", sums), False, "verify(a file not in SHA256SUMS)")


M3_4 = Mission(
    id="3.4", title="Check a download's fingerprint", concept="hashlib + chunks",
    why="Before you run a tool you downloaded, compare its SHA-256 with the one its author published. One changed byte gives a totally different hash.",
    example=[
        ("import hashlib", ""),
        ('print(hashlib.sha256(b"hello").hexdigest())', "Hash some bytes: a 64-character fingerprint."),
        ('print(hashlib.sha256(b"hellO").hexdigest())', "One letter changed, completely different hash."),
        ("h = hashlib.sha256()", "For files: start an empty hash..."),
        ('with open("data/targets.txt", "rb") as f:', ""),
        ("    while True:", ""),
        ("        chunk = f.read(4096)", '...read 4 KB at a time. b"" means end of file...'),
        ("        if not chunk:", ""),
        ("            break", ""),
        ("        h.update(chunk)", "...and feed each chunk in."),
        ("print(h.hexdigest())", ""),
    ],
    task=[
        "sha256_file(path): the file's SHA-256 hex digest, read in chunks.",
        'verify(path, sums_path): find the "<hash>  <filename>" line for this file and compare.',
        "os.path.basename(path) gives just the filename.",
    ],
    file="unit3/m4_sha256.py",
    check=check_3_4,
    hints=(
        "sha256_file is the bottom half of the example. In verify, split() each line into [hash, name].",
        "for line in f:\n    parts = line.split()\n    if len(parts) == 2 and parts[1] == name:\n        return parts[0] == sha256_file(path)",
    ),
    learned="Hashes prove integrity: same bytes, same hash. Always verify downloads before running them.",
    run_it="python workspace/unit3/m4_sha256.py",
)

# --------------------------------------------------------------------- 3.5

def check_3_5(t):
    t.load()
    users = t.call("load_users", "data/users.json")
    t.must(isinstance(users, list) and len(users) == 8, "load_users() gives 8 users",
           f"got {type(users).__name__} with {len(users) if hasattr(users, '__len__') else '?'} items")
    t.equal(t.call("shared_passwords", users), [["alice", "dave"], ["bob", "erin", "frank"]], "shared_passwords(users)")
    fake = [{"user": "z", "md5": "1"}, {"user": "y", "md5": "1"}, {"user": "x", "md5": "2"}]
    t.equal(t.call("shared_passwords", fake), [["y", "z"]], "shared_passwords(): each group sorted")


M3_5 = Mission(
    id="3.5", title="Same hash, same password", concept="json + grouping",
    why="Unsalted hashes leak secrets: two users with the same hash have the same password. That's why real systems salt their hashes.",
    example=[
        ("import hashlib, json", ""),
        ('print(hashlib.md5(b"password1").hexdigest())', "Same input, same hash, on every machine. No salt, no surprise."),
        ('with open("data/users.json") as f:', ""),
        ("    users = json.load(f)", "JSON text becomes Python lists and dicts."),
        ("print(users[0])", "{'user': 'alice', 'md5': '...'}"),
        ("groups = {}", ""),
        ("for u in users[:3]:", "Just the first 3, to see the idea."),
        ('    groups.setdefault(u["md5"], []).append(u["user"])', "Get this hash's list (make [] if new), add the name."),
        ("print(groups)", ""),
    ],
    task=[
        "load_users(path): return the list from the JSON file.",
        "shared_passwords(users): groups of 2+ users with the same md5.",
        "Sort each group, then sort the list of groups.",
    ],
    file="unit3/m5_shared_hashes.py",
    check=check_3_5,
    hints=(
        "Group into a dict (hash -> list of names) like the example, then keep the lists with len() >= 2.",
        "for names in groups.values():\n    if len(names) >= 2:\n        shared.append(sorted(names))\nreturn sorted(shared)",
    ),
    learned="Fast unsalted hashes (md5, sha256) are wrong for passwords. Use a salted slow hash: hashlib.scrypt or pbkdf2_hmac.",
    run_it="python workspace/unit3/m5_shared_hashes.py",
)

Q3 = Quiz(id="3.Q", title="Unit 3 quiz", questions=[
    Question('What is b"abc"[0]?', ['"a"', "97", 'b"a"'], 1, "Indexing bytes gives a number (the byte's value)."),
    Question("base64 is...", ["encryption", "an encoding anyone can reverse", "a hash"], 1,
             "No key, no secret. b64decode() undoes it."),
    Question("You change one byte of a file. Its SHA-256...", ["changes a little", "changes completely", "stays the same"], 1,
             "That's what makes hashes good fingerprints."),
    Question("Best way to store passwords?", ["md5(password)", "base64(password)", "a salted slow hash like scrypt or pbkdf2"], 2,
             "Salt stops 'same hash = same password'. Slow makes guessing expensive."),
    Question("To turn bytes into text, you call...", [".encode()", ".decode()", "str.bytes()"], 1,
             "decode: bytes to str. encode: str to bytes."),
])

UNIT = Unit(
    number=3, title="Encoding and hashing",
    intro="Bytes vs text, hex, base64, and what hashes are (and aren't) for.",
    steps=[M3_1, M3_2, M3_3, D3_1, M3_4, M3_5, Q3],
)
