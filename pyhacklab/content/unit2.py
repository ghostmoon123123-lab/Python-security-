"""Unit 2: Parsing logs into findings."""

from ..model import Drill, Mission, Question, Quiz, Unit

FIRST_FAILED = "Dec  6 03:20:10 lab-web01 sshd[2200]: Failed password for root from 203.0.113.50 port 40001 ssh2"
INVALID = "Dec  6 03:20:16 lab-web01 sshd[2202]: Failed password for invalid user admin from 203.0.113.50 port 40003 ssh2"
ACCEPTED = "Dec  6 03:43:30 lab-web01 sshd[2410]: Accepted password for msfadmin from 198.51.100.23 port 33007 ssh2"
NIKTO_LINE = ('203.0.113.99 - - [06/Dec/2026:10:00:38 +0000] "GET /admin.php HTTP/1.1" 404 210 "-" '
              '"Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000435)"')
POST_LINE = ('192.0.2.10 - - [06/Dec/2026:10:01:02 +0000] "POST /dvwa/login.php HTTP/1.1" 302 0 "-" '
             '"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"')
JUNK_LINE = '198.51.100.200 - - [06/Dec/2026:10:03:20 +0000] "\\x16\\x03\\x01\\x00" 400 226 "-" "-"'
SCANNERS = {"203.0.113.99", "198.51.100.44", "203.0.113.7", "192.0.2.66"}

# --------------------------------------------------------------------- 2.1

def check_2_1(t):
    t.load()
    lines = t.call("failed_lines", "data/auth.log")
    t.must(isinstance(lines, list), "failed_lines() returns a list", f"it returned {type(lines).__name__}")
    t.equal(len(lines), 20, "found 20 failed-password lines")
    t.check(all("Failed password" in line for line in lines), 'every line has "Failed password"',
            '"Failed publickey" lines are something else. Match "Failed password" exactly.')
    t.check(all(not line.endswith("\n") for line in lines), "no newline at the end of lines",
            "Use line.rstrip() before appending.")
    t.check(lines[:1] == [FIRST_FAILED], "first line is the 03:20:10 one", f"got {lines[:1]!r}")


M2_1 = Mission(
    id="2.1", title="Grab the failed logins", concept="filtering a file",
    why="auth.log records every SSH login attempt. Failed ones are where brute-force attacks show up.",
    example=[
        ("hits = []", ""),
        ('with open("data/auth.log") as f:', "The practice log. Real ones live in /var/log/auth.log."),
        ("    for line in f:", ""),
        ('        if "Accepted" in line:', "`in` on strings: does this text appear anywhere in the line?"),
        ("            hits.append(line.rstrip())", 'rstrip() trims the "\\n" off the right end only.'),
        ('print(len(hits), "successful logins")', ""),
        ("for hit in hits:", ""),
        ("    print(hit)", "Read these. Who logged in, and from where?"),
    ],
    task=[
        'failed_lines(path): every line containing "Failed password", with the newline trimmed.',
        "Careful: there's a \"Failed publickey\" line too. It's not a password failure.",
    ],
    file="unit2/m1_failed_lines.py",
    check=check_2_1,
    hints=(
        'The example, with "Failed password" instead of "Accepted", wrapped in a function that returns hits.',
        'Inside the loop:  if "Failed password" in line:  hits.append(line.rstrip())',
    ),
    learned="Reading a log is a loop plus an if. Match on exact phrases, not loose words.",
    run_it="python workspace/unit2/m1_failed_lines.py",
)

# --------------------------------------------------------------------- 2.2

def check_2_2(t):
    t.load()
    t.equal(t.call("parse_failed", FIRST_FAILED), {"user": "root", "ip": "203.0.113.50", "port": 40001},
            "parse_failed(root line)")
    t.equal(t.call("parse_failed", INVALID), {"user": "admin", "ip": "203.0.113.50", "port": 40003},
            "parse_failed('invalid user admin' line)")
    t.equal(t.call("parse_failed", ACCEPTED), None, "parse_failed(Accepted line) is None")
    hits = t.call("all_failed", "data/auth.log")
    t.equal(len(hits), 20, "all_failed() finds 20")
    t.check(all(isinstance(h, dict) for h in hits), "all_failed() gives only dicts (no Nones)",
            "Skip lines where parse_failed() returns None.")


M2_2 = Mission(
    id="2.2", title="Regex: user, IP and port", concept="re + groups",
    why="split() breaks when the line shape changes ('invalid user admin'). A regular expression describes the shape once and handles both.",
    example=[
        ("import re", "The regular-expression module."),
        ('line = "Failed password for invalid user admin from 203.0.113.50 port 4444 ssh2"', ""),
        ('pattern = r"Failed password for (?:invalid user )?(\\S+) from (\\S+) port (\\d+)"',
         'r"..." is a raw string, so backslashes stay as they are. Pieces below.'),
        ("m = re.search(pattern, line)", "Look for the pattern anywhere in line. Gives a match, or None."),
        ("if m:", "Always check: None means no match."),
        ("    print(m.group(1), m.group(2), m.group(3))", "Each ( ) is a group, numbered from 1: admin 203.0.113.50 4444"),
    ],
    extra=("Pattern pieces", [
        ("(\\S+)", "one or more non-space characters, captured"),
        ("(\\d+)", "one or more digits, captured"),
        ("(?:invalid user )?", "optional text: matches with or without it, not captured"),
        ("everything else", "must appear exactly as written"),
    ]),
    task=[
        'parse_failed(line): return {"user", "ip", "port"} with port as an int, or None if no match.',
        "all_failed(path): parse_failed() every line of the file, keep only the dicts.",
    ],
    file="unit2/m2_regex.py",
    check=check_2_2,
    hints=(
        "m = re.search(PATTERN, line). If not m: return None. Groups are strings, so wrap the port in int().",
        'return {"user": m.group(1), "ip": m.group(2), "port": int(m.group(3))}',
    ),
    learned="A regex describes a line's shape. Groups pull out the parts. Always handle 'no match'.",
    run_it="python workspace/unit2/m2_regex.py",
)

# --------------------------------------------------------------------- 2.3

def check_2_3(t):
    t.load()
    t.equal(t.call("suspicious_ips", "data/auth.log"), [("203.0.113.50", 12), ("198.51.100.23", 6)],
            "suspicious_ips(auth.log)")
    t.equal(t.call("suspicious_ips", "data/auth.log", 2),
            [("203.0.113.50", 12), ("198.51.100.23", 6), ("192.0.2.77", 2)], "threshold=2")
    t.equal(t.call("suspicious_ips", "data/auth.log", 100), [], "threshold=100")


M2_3 = Mission(
    id="2.3", title="Rank the suspicious IPs", concept="Counter + sorted(key=)",
    why="Turn 20 noisy lines into a short list: which IPs failed most, worst first.",
    example=[
        ("from collections import Counter", "Counter is a dict built for counting."),
        ('ips = ["10.0.0.5", "10.0.0.9", "10.0.0.5"]', ""),
        ("counts = Counter(ips)", "Counts each item in one go."),
        ("print(counts)", "Counter({'10.0.0.5': 2, '10.0.0.9': 1})"),
        ('counts["10.0.0.7"] += 1', "Missing keys start at 0, so += 1 just works."),
        ('pairs = [("b", 1), ("a", 3)]', "A list of (name, count) pairs."),
        ("print(sorted(pairs, key=lambda p: p[1], reverse=True))",
         "Sort by item [1] (the count), biggest first. lambda is a tiny one-line function."),
    ],
    task=[
        "suspicious_ips(path, threshold=5): list of (ip, failures) pairs.",
        "Only IPs with failures >= threshold. Most failures first.",
        "parse_failed() is imported for you.",
    ],
    file="unit2/m3_rank_ips.py",
    check=check_2_3,
    hints=(
        'Loop the file, hit = parse_failed(line), and if hit: counts[hit["ip"]] += 1. Then filter and sort.',
        "pairs = [(ip, n) for ip, n in counts.items() if n >= threshold]\nreturn sorted(pairs, key=lambda p: p[1], reverse=True)",
    ),
    learned="Count with Counter, filter with a threshold, sort with key= to rank findings.",
    run_it="python workspace/unit2/m3_rank_ips.py",
)

# --------------------------------------------------------------------- 2.D3

D2_1 = Drill(
    id="2.D3", title="What does this script report?", concept="reading a detector",
    code='''failed = set()
alerts = []
with open("data/auth.log") as f:
    for line in f:
        m = re.search(r"from (\\S+) port", line)
        if not m:
            continue
        ip = m.group(1)
        if "Failed password" in line:
            failed.add(ip)
        elif "Accepted" in line and ip in failed:
            alerts.append(ip)
print(alerts)''',
    question="What does this script report?",
    choices=[
        "Every IP that logged in successfully",
        "IPs that failed a password, then later logged in successfully",
        "IPs that failed more than once",
        "IPs that never logged in",
    ],
    answer=1,
    own_words=True,
    explain="It remembers every IP with a failed password, then flags any of those that later get in. "
            "On the practice log it prints ['192.0.2.77', '198.51.100.23']. The first is a typo-prone user. "
            "The second tried 6 fake usernames, then got in as msfadmin: a brute force that worked.",
    hints=("What goes into `failed`? What has to be true to reach alerts.append()?",
           "`elif` only runs when the first `if` was False. And `ip in failed` asks: did this IP fail before?"),
)

# --------------------------------------------------------------------- 2.4

def check_2_4(t):
    t.load()
    t.equal(t.call("parse_access", NIKTO_LINE),
            {"ip": "203.0.113.99", "method": "GET", "path": "/admin.php", "status": 404,
             "agent": "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000435)"}, "parse_access(Nikto line)")
    hit = t.call("parse_access", POST_LINE)
    t.check(isinstance(hit, dict) and hit.get("status") == 302 and type(hit.get("status")) is int,
            "status is an int (302)", f"got {hit!r}. Use int() on the status.")
    t.check(isinstance(hit, dict) and hit.get("method") == "POST", "method is POST", f"got {hit!r}")
    t.equal(t.call("parse_access", JUNK_LINE), None, "junk line gives None")


M2_4 = Mission(
    id="2.4", title="Parse a web log line", concept="named groups",
    why="Web server logs show scanners and probes hitting Metasploitable's apps. Each line packs IP, request, status and user agent.",
    example=[
        ("import re", ""),
        ("line = '203.0.113.99 - - [06/Dec/2026:10:00:38 +0000] \"GET /admin.php HTTP/1.1\" 404 210'", "Start of a web log line."),
        ('m = re.search(r\'^(?P<ip>\\S+) .*?"(?P<method>[A-Z]+) (?P<path>\\S+)\', line)',
         "(?P<name>...) is a group with a name, not just a number."),
        ('print(m.group("ip"), m.group("method"), m.group("path"))', "203.0.113.99 GET /admin.php"),
        ("print(m.groupdict())", "Every named group as a dict, in one go."),
    ],
    task=[
        "PATTERN is written for you. Read its names: ip, method, path, status, agent.",
        "parse_access(line): return the dict of those 5, with status as an int.",
        "Return None if the line doesn't match. data/access.log has a junk line.",
    ],
    file="unit2/m4_access_parse.py",
    check=check_2_4,
    hints=(
        "m.groupdict() gives you the dict almost done. One value needs converting.",
        'hit = m.groupdict()\nhit["status"] = int(hit["status"])\nreturn hit',
    ),
    learned="Named groups make regex results readable. Convert numbers yourself: groups are always strings.",
    run_it="python workspace/unit2/m4_access_parse.py",
)

# --------------------------------------------------------------------- 2.5

def check_2_5(t):
    t.load()
    got = t.call("find_scanners", "data/access.log")
    t.must(isinstance(got, set), "find_scanners() returns a set", f"it returned {type(got).__name__}")
    t.equal(got, SCANNERS, "find_scanners(access.log)")
    t.equal(t.call("find_scanners", "data/access.log", 100), {"203.0.113.99", "198.51.100.44", "203.0.113.7"},
            "max_404=100 leaves only the tool user agents")


M2_5 = Mission(
    id="2.5", title="Spot the scanners", concept="sets + any()",
    why="Scanners leave fingerprints: piles of 404s, or the tool's name right in the User-Agent.",
    example=[
        ("seen = set()", "A set holds unique items. Adding a duplicate does nothing."),
        ('seen.add("10.0.0.5")', ""),
        ('seen.add("10.0.0.5")', ""),
        ("print(seen)", "{'10.0.0.5'}: still just one."),
        ('agent = "Mozilla/5.00 (Nikto/2.1.6)"', ""),
        ('tools = ["nikto", "sqlmap"]', ""),
        ("print(any(t in agent.lower() for t in tools))",
         "any() is True if at least one check is True. lower() so 'Nikto' matches 'nikto'."),
    ],
    task=[
        "find_scanners(path, max_404=5): return a set of IPs that",
        "  got max_404 or more 404s, OR used a user agent naming one of TOOLS.",
        "Skip lines where parse_access() returns None.",
    ],
    file="unit2/m5_scanners.py",
    check=check_2_5,
    hints=(
        "Keep two things: a Counter of 404s per IP, and a set of IPs. Check the agent on every line; check the 404 counts after the loop.",
        'if any(tool in hit["agent"].lower() for tool in TOOLS): found.add(hit["ip"])\n'
        "After the loop: add every ip whose 404 count >= max_404.",
    ),
    learned="Sets dedupe for free. any() checks a list of conditions in one line.",
    run_it="python workspace/unit2/m5_scanners.py",
)

# --------------------------------------------------------------------- 2.6

def check_2_6(t):
    t.load()
    out = t.tmp() / "report.md"
    t.call("write_report", "data/auth.log", "data/access.log", str(out))
    t.must(out.exists(), "write_report() created the file", "Open out_path with \"w\" and write to it.")
    text = out.read_text()
    t.check(text.lstrip().startswith("# "), 'starts with a "# " title', "The first line should be like: # Log review")
    t.check("## SSH brute force" in text, 'has "## SSH brute force"', "")
    t.check("| 203.0.113.50 | 12 |" in text and "| 198.51.100.23 | 6 |" in text, "table rows for both brute-forcers",
            "Rows look like: | 203.0.113.50 | 12 |")
    t.check("## Web scanners" in text, 'has "## Web scanners"', "")
    t.check(all(f"- {ip}" in text for ip in SCANNERS), "a '- ip' line for each scanner", "")
    t.check(text.endswith("\n"), "file ends with a newline", 'Add + "\\n" at the end.')
    t.show_markdown("Your report", text)


M2_6 = Mission(
    id="2.6", title="Write the report", concept="writing files",
    why="Findings nobody can read don't exist. A short markdown report is what you hand over.",
    example=[
        ('rows = [("203.0.113.50", 12), ("198.51.100.23", 6)]', ""),
        ('lines = ["# Failed SSH logins", "", "| IP | Failures |", "|---|---|"]',
         "A list of lines. A markdown table is just text with | pipes."),
        ("for ip, n in rows:", ""),
        ('    lines.append(f"| {ip} | {n} |")', "One table row per finding."),
        ('text = "\\n".join(lines) + "\\n"', "join glues the list into one string, a newline between each."),
        ('with open("reports/example.md", "w") as f:', '"w" means write: create the file, or wipe it first.'),
        ("    f.write(text)", ""),
        ("print(text)", "Open reports/example.md to see it."),
    ],
    task=[
        "write_report(auth_path, web_path, out_path) writes markdown with:",
        '  a "# " title, "## SSH brute force" + a | IP | Failures | table,',
        '  "## Web scanners" + one "- ip" line per scanner (sorted).',
    ],
    file="unit2/m6_report.py",
    check=check_2_6,
    hints=(
        "Build a list of lines like the example, loop over suspicious_ips() then sorted(find_scanners()), then write once.",
        'for ip in sorted(find_scanners(web_path)):\n    lines.append(f"- {ip}")\n'
        'with open(out_path, "w") as f:\n    f.write("\\n".join(lines) + "\\n")',
    ),
    learned="Build a list of lines, join with \\n, write once. Markdown keeps reports readable anywhere.",
    run_it="python workspace/unit2/m6_report.py",
)

Q2 = Quiz(id="2.Q", title="Unit 2 quiz", questions=[
    Question('m = re.search(r"port (\\d+)", "from x port 22 ssh2")\nWhat is m.group(1)?', ['"22" (a string)', "22 (an int)", '"port 22"'], 0,
             "Groups are always strings. Wrap them in int() when you need a number."),
    Question("What does \\S+ match?", ["One or more spaces", "One or more non-space characters", "Any single letter"], 1,
             "\\s is whitespace, \\S is the opposite. + means one or more."),
    Question("You want each IP only once. Best type?", ["list", "set", "str"], 1,
             "Sets ignore duplicates automatically."),
    Question('open(path, "w") on a file that already exists...', ["adds to the end", "erases it first", "raises an error"], 1,
             'Use "a" (append) to add to the end instead.'),
    Question("Which pattern in auth.log deserves a closer look?",
             ["Many failures, then a success, from the same IP", "One publickey login from your own IP", "A 'session closed' line"], 0,
             "Failures followed by success can mean a password guess worked."),
])

UNIT = Unit(
    number=2, title="Parsing",
    intro="Read SSH and web server logs, find failed logins and scanners, and write a report.",
    steps=[M2_1, M2_2, M2_3, D2_1, M2_4, M2_5, M2_6, Q2],
)
