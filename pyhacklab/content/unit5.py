"""Unit 5: The web, with requests."""

from .. import guard, minilab
from ..model import Drill, Mission, Question, Quiz, Unit

BASE = "http://127.0.0.1:40080"
CRAWLED = sorted(BASE + p for p in [
    "/", "/twiki/", "/twiki/bin/view/Main/WebHome", "/phpMyAdmin/", "/mutillidae/",
    "/mutillidae/index.php?page=home.php", "/mutillidae/index.php?page=login.php",
    "/dvwa/", "/dvwa/login.php", "/dvwa/about.php", "/dvwa/missing.php", "/dav/", "/dav/notes.txt",
])
ALL_SECURITY = ["Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options"]
VM_PATHS = ["/", "/dvwa/", "/mutillidae/", "/phpMyAdmin/", "/twiki/", "/dav/", "/admin/", "/server-status", "/robots.txt", "/nope/"]

# --------------------------------------------------------------------- 5.1

def check_5_1(t):
    t.load()
    paths = ["/", "/admin/", "/old-index.html", "/nope", "/robots.txt"]
    want = {"/": 200, "/admin/": 403, "/old-index.html": 301, "/nope": 404, "/robots.txt": 200}
    got = t.call("probe", BASE, paths)
    t.equal(got, want, "probe(lab, 5 paths)")
    if isinstance(got, dict) and got.get("/old-index.html") == 200:
        t.check(False, "/old-index.html shows 301", "You followed the redirect. Pass allow_redirects=False.")
    t.equal(t.call("interesting", want), ["/", "/admin/", "/old-index.html", "/robots.txt"], "interesting(results)")


def vm_5_1(t, target):
    t.load()
    results, err = t.soft_call("probe", f"http://{target}", VM_PATHS)
    if err:
        t.say(err)
        return
    for path, code in results.items():
        t.say(f"{code}  {path}")


M5_1 = Mission(
    id="5.1", title="Status codes", concept="requests.get", minilab=True,
    why="Status codes are the server's one-word answer: 200 here it is, 301 moved, 403 forbidden (but it exists!), 404 nothing.",
    example=[
        ("import requests", ""),
        ('r = requests.get("http://127.0.0.1:40080/", timeout=5)', "GET the page. Always set a timeout."),
        ("print(r.status_code)", "200 = OK"),
        ('print(r.headers["Server"])', "Response headers work like a dict."),
        ('r = requests.get("http://127.0.0.1:40080/admin/", timeout=5)', ""),
        ("print(r.status_code)", "403 = Forbidden. It exists, you just can't see it. Interesting!"),
        ('r = requests.get("http://127.0.0.1:40080/old-index.html", timeout=5, allow_redirects=False)',
         "Don't follow redirects, so you see the 301 itself."),
        ('print(r.status_code, r.headers["Location"])', "301 / means 'moved, look over there'."),
    ],
    task=[
        "probe(base, paths): GET base + path for each one, without following redirects.",
        "Return {path: status code}.",
        "interesting(results): the paths that aren't 404, sorted.",
    ],
    file="unit5/m1_status.py",
    check=check_5_1,
    hints=(
        "Loop over paths, r = requests.get(base + path, timeout=5, allow_redirects=False), store r.status_code.",
        "return sorted(path for path, code in results.items() if code != 404)",
    ),
    learned="Status codes map a site. 403 and 301 are findings, not failures.",
    vm=vm_5_1, vm_note="Probes 10 paths on your VM's web server.",
    run_it="python workspace/unit5/m1_status.py",
)

# --------------------------------------------------------------------- 5.2

def check_5_2(t):
    t.load()
    t.equal(t.call("header_audit", BASE + "/"),
            {"server": "Apache/2.2.8 (Ubuntu) DAV/2", "powered_by": "PHP/5.2.4-2ubuntu5.10", "missing": ALL_SECURITY},
            "header_audit(lab /)")
    t.equal(t.call("header_audit", BASE + "/secure/"),
            {"server": "Apache/2.2.8 (Ubuntu) DAV/2", "powered_by": "", "missing": ALL_SECURITY[:2]},
            "header_audit(lab /secure/)")


def vm_5_2(t, target):
    t.load()
    for path in ["/", "/dvwa/", "/mutillidae/"]:
        audit, err = t.soft_call("header_audit", f"http://{target}{path}")
        if err:
            t.say(f"{path}: {err}")
            continue
        t.say(f"{path}")
        t.say(f"   server: {audit.get('server') or '-'}   powered by: {audit.get('powered_by') or '-'}")
        t.say(f"   missing: {', '.join(audit.get('missing', [])) or 'none'}")


M5_2 = Mission(
    id="5.2", title="Header audit", concept="response headers", minilab=True,
    why="Headers leak software versions (Server, X-Powered-By) and show which browser defenses are missing. Both belong in a report.",
    example=[
        ("import requests", ""),
        ('r = requests.get("http://127.0.0.1:40080/", timeout=5)', ""),
        ("for name, value in r.headers.items():", "Loop over every header."),
        ('    print(f"{name}: {value}")', ""),
        ('print(r.headers.get("x-powered-by"))', "Header names ignore case: x-powered-by finds X-Powered-By."),
        ('print("X-Frame-Options" in r.headers)', "False: this defense is missing."),
    ],
    task=[
        'header_audit(url): return {"server", "powered_by", "missing"}.',
        'Use "" for headers that aren\'t there.',
        '"missing" = the SECURITY_HEADERS it doesn\'t send, sorted.',
    ],
    file="unit5/m2_headers.py",
    check=check_5_2,
    hints=(
        'r.headers.get("Server", "") gives "" when it\'s missing. For "missing", check each header with `not in r.headers`.',
        'missing = [h for h in SECURITY_HEADERS if h not in r.headers]\n'
        'return {"server": r.headers.get("Server", ""), "powered_by": r.headers.get("X-Powered-By", ""), "missing": sorted(missing)}',
    ),
    learned="Headers tell you what runs a site and how well it's defended. Both go in your notes.",
    vm=vm_5_2, vm_note="Audits headers on 3 pages of your VM.",
    run_it="python workspace/unit5/m2_headers.py",
)

# --------------------------------------------------------------------- 5.3

def check_5_3(t):
    t.load()
    t.equal(t.call("disallowed", BASE), ["/admin/", "/backup/", "/dvwa/config/"], "disallowed(lab)")
    t.equal(t.call("disallowed", BASE + "/nothing-here"), [], "disallowed() when robots.txt is a 404")


def vm_5_3(t, target):
    t.load()
    for base in [f"http://{target}", f"http://{target}/mutillidae"]:
        paths, err = t.soft_call("disallowed", base)
        t.say(f"{base}/robots.txt")
        t.say(f"   {err or ', '.join(paths) or '(nothing, or no robots.txt)'}")


M5_3 = Mission(
    id="5.3", title="Read robots.txt", concept="response.text + parsing", minilab=True,
    why="robots.txt asks search engines to skip certain paths. It's public, and often points at exactly the places worth a look.",
    example=[
        ("import requests", ""),
        ('r = requests.get("http://127.0.0.1:40080/robots.txt", timeout=5)', ""),
        ("print(r.text)", ".text is the body as a string."),
        ("for line in r.text.splitlines():", "splitlines() splits on any kind of line ending."),
        ('    if line.lower().startswith("user-agent"):', "lower() first, so case doesn't matter."),
        ('        print("rule for:", line.split(":", 1)[1].strip())', "Take what's after the first ':' and trim it."),
    ],
    task=[
        'disallowed(base): GET base + "/robots.txt"; [] if the status isn\'t 200.',
        'Return the value of every "Disallow:" line, in order.',
        "Ignore case, and skip empty values.",
    ],
    file="unit5/m3_robots.py",
    check=check_5_3,
    hints=(
        'Same loop as the example, checking for "disallow:" instead. Only append the value if it isn\'t "".',
        'if line.lower().startswith("disallow:"):\n    value = line.split(":", 1)[1].strip()\n    if value:\n        paths.append(value)',
    ),
    learned="robots.txt is a free map of what the owner would rather you didn't look at.",
    vm=vm_5_3, vm_note="Reads robots.txt on your VM (site root and Mutillidae).",
    run_it="python workspace/unit5/m3_robots.py",
)

# --------------------------------------------------------------------- 5.D6

D5_1 = Drill(
    id="5.D6", title="Why won't it stop?", concept="crawler safety",
    code="""def crawl(start):
    queue = [start]
    found = []
    while queue:
        url = queue.pop(0)
        found.append(url)
        html = requests.get(url, timeout=5).text
        for link in extract_links(html):
            queue.append(urljoin(url, link))
    return found""",
    question="On the mini-lab this never finishes, and it would also wander off to example.com.\nWhat's missing?",
    choices=[
        "A set of pages already seen, and a check that links stay on the same host",
        "A timeout, and a User-Agent header",
        "A sleep between requests, and a try/except",
        "Sorting the queue, and a max URL length",
    ],
    answer=0,
    explain="Pages link back to each other, so without a `seen` set the queue refills forever. "
            "Without comparing urlparse(link).netloc to the start host, it follows any link anywhere, "
            "including sites you have no permission to touch.",
    hints=("Page A links to B, and B links back to A. What happens to the queue?", "Where would a link to http://example.com/ go?"),
)

# --------------------------------------------------------------------- 5.4

def check_5_4(t):
    t.load()
    got = t.call("crawl", BASE + "/")
    left = [h for h in guard.lookups if h not in ("localhost",)]
    t.check(not left and not guard.blocked, "stayed on the lab host",
            f"Your crawler tried to reach {left or guard.blocked}. Skip links whose netloc isn't the start host.")
    t.equal(got, CRAWLED, "crawl(lab) fetched the 13 lab pages")
    if minilab.request_log:
        risky = [p for p in minilab.request_log if any(w in p for w in ("logout", "set-up"))]
        t.check(not risky, "never clicked logout / set-up links", f"It fetched {risky}. Check SKIP_WORDS before queueing.")
    small = t.call("crawl", BASE + "/", 3)
    t.check(isinstance(small, list) and len(small) == 3, "crawl(lab, max_pages=3) fetches exactly 3",
            f"got {len(small) if isinstance(small, list) else small!r}")


def vm_5_4(t, target):
    t.load()
    urls, err = t.soft_call("crawl", f"http://{target}/", 40)
    if err:
        t.say(err)
        return
    t.say(f"{len(urls)} pages:")
    for url in urls:
        t.say(f"   {url}")


M5_4 = Mission(
    id="5.4", title="Crawl the lab", concept="queue + set + urljoin", minilab=True, timeout=40,
    why="A crawler maps a site by following links, and every page is attack surface. Stay on your target's host and never fetch a page twice.",
    example=[
        ("from urllib.parse import urljoin, urlparse, urldefrag", ""),
        ('page = "http://127.0.0.1:40080/dvwa/"', ""),
        ('print(urljoin(page, "login.php"))', "Relative link to full URL: .../dvwa/login.php"),
        ('print(urljoin(page, "/twiki/"))', "Starts with / so it's from the site root: .../twiki/"),
        ('print(urldefrag(urljoin(page, "#top")).url)', "Drop the #fragment: it's the same page."),
        ('print(urlparse("http://example.com/x").netloc)', "netloc is host:port. Compare it to stay on one site."),
        ('print(urlparse("mailto:a@b.c").scheme)', "mailto: links aren't web pages. Only follow http/https."),
    ],
    task=[
        "Fill in crawl() by following the TODO steps in the file.",
        "Return the sorted list of pages you fetched (at most max_pages).",
        "Stay on the start host. Skip SKIP_WORDS links: they log out or wipe data.",
    ],
    file="unit5/m4_crawler.py",
    check=check_5_4,
    hints=(
        "url = queue.pop(0) takes the first item. After fetching, loop extract_links(r.text) and apply the skip rules in order.",
        "full = urldefrag(urljoin(url, link)).url\nparts = urlparse(full)\n"
        "if parts.scheme not in (\"http\", \"https\") or parts.netloc != host: continue\n"
        "if any(w in full.lower() for w in SKIP_WORDS) or full in seen: continue\nseen.add(full); queue.append(full)",
    ),
    learned="queue + seen set = a crawl that ends. Host checks keep you in scope; skip-lists keep you from breaking things.",
    vm=vm_5_4, vm_note="Crawls your VM's web root (up to 40 pages). GET requests only; risky links are skipped.",
    vm_timeout=240,
    run_it="python workspace/unit5/m4_crawler.py",
)

Q5 = Quiz(id="5.Q", title="Unit 5 quiz", questions=[
    Question("A 403 status means...", ["not found", "it exists, but you're not allowed", "the server crashed"], 1,
             "403 is a finding: something is there."),
    Question("Why pass timeout=5 to requests.get()?", ["It's required", "So a dead server can't hang your script", "Faster downloads"], 1,
             "Without a timeout, requests can wait forever."),
    Question('urljoin("http://h/a/b.php", "c.php") gives...', ["http://h/c.php", "http://h/a/c.php", "http://h/a/b.php/c.php"], 1,
             "A relative link replaces the last part of the path."),
    Question("Your crawler finds a link to http://example.com/. It should...", ["follow it", "skip it: not your target", "follow it if it's a 200"], 1,
             "Only touch systems you own or have written permission to test."),
    Question("The Server header says Apache/2.2.8. Why does that matter?",
             ["It doesn't", "Old versions often have known vulnerabilities to look up", "It proves the site is secure"], 1,
             "Versions turn into CVE lookups during recon."),
])

UNIT = Unit(
    number=5, title="Web",
    intro="HTTP status codes, headers, robots.txt and a crawler, against the mini-lab and then Metasploitable's web apps.",
    steps=[M5_1, M5_2, M5_3, D5_1, M5_4, Q5],
)
