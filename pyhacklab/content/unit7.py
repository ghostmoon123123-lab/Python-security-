"""Unit 7: Capstone. Your own recon tool, built in four steps."""

from pathlib import Path

from .. import minilab
from ..model import Mission, Unit

LAB = "127.0.0.1"
FILE = "unit7/recon.py"
SSH = "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"
FTP = "220 (vsFTPd 2.3.4)"
WEB = {"status": 200, "server": minilab.SERVER_HEADER, "title": minilab.TITLE}
RUN_IT = "python workspace/unit7/recon.py 127.0.0.1 -p 40000-40100"

# --------------------------------------------------------------------- 7.1

def check_7_1(t):
    t.load()
    parser = t.call("build_parser")
    args, err = t.attempt(parser.parse_args, ["127.0.0.1"])
    t.must(err is None, "build_parser() accepts a target", f"argparse said: {err!r}")
    t.equal((args.target, getattr(args, "ports", None), getattr(args, "out", "missing"), getattr(args, "timeout", None)),
            ("127.0.0.1", "1-1024", None, 0.5), "defaults: (target, ports, out, timeout)")
    args, err = t.attempt(parser.parse_args, ["x", "-p", "22", "-o", "r.md", "-t", "2"])
    t.check(err is None and (args.ports, args.out, args.timeout) == ("22", "r.md", 2.0),
            "-p, -o and -t work (timeout is a float)", f"argparse said: {err!r}" if err else f"got {args}")
    t.equal(t.call("parse_ports", "22,80-82"), [22, 80, 81, 82], 'parse_ports("22,80-82")')
    t.raises(ValueError, "parse_ports", "ssh")
    for outside in ["8.8.8.8", "203.0.113.5"]:
        code, out = t.call_output("main", [outside])
        t.check(code == 1 and "refused" in out.lower(), f"main(['{outside}']) prints Refused and returns 1",
                f"returned {code!r}, printed {out.strip()[:100]!r}")
    code, out = t.call_output("main", [LAB, "-p", "40023"])
    t.check(code == 0 and "refused" not in out.lower(), "main(['127.0.0.1', ...]) is allowed",
            f"returned {code!r}, printed {out.strip()[:100]!r}")


M7_1 = Mission(
    id="7.1", title="Capstone: arguments and scope", concept="argparse + safety",
    why="A recon tool's first job is refusing to run against anything outside your lab. Everything else comes after.",
    example=[
        ("import argparse", ""),
        ("from pyhacklab.safety import require_lab_target, TargetRefused", ""),
        ("parser = argparse.ArgumentParser()", ""),
        ('parser.add_argument("target")', ""),
        ('parser.add_argument("-o", "--out", default=None)', "default=None means 'not given'."),
        ('args = parser.parse_args(["8.8.8.8"])', ""),
        ("try:", ""),
        ("    require_lab_target(args.target)", ""),
        ("except TargetRefused as err:", ""),
        ('    print(f"Refused: {err}")', "In main() you'd then `return 1`."),
    ],
    task=[
        "Open workspace/unit7/recon.py. This file is your capstone: all of Unit 7 builds it.",
        "Do the TODO 7.1 parts: build_parser(), parse_ports() (copy yours from 6.1),",
        "  and the scope check at the top of main().",
    ],
    file=FILE,
    check=check_7_1,
    hints=(
        "build_parser is 4 add_argument lines (look at your 6.2). The scope check is the example's try/except plus `return 1`.",
        'parser.add_argument("-o", "--out", default=None)\nparser.add_argument("-t", "--timeout", type=float, default=0.5)\n'
        "...\ntry:\n    ip = require_lab_target(args.target)\nexcept TargetRefused as err:\n    print(f\"Refused: {err}\")\n    return 1",
    ),
    learned="Scope check first, always. Your tool now refuses targets outside the lab.",
    run_it="python workspace/unit7/recon.py 8.8.8.8",
)

# --------------------------------------------------------------------- 7.2

def check_7_2(t):
    t.load()
    t.equal(t.call("is_open", LAB, 40022, 1.0), True, "is_open(lab, 40022, 1.0)")
    t.equal(t.call("is_open", LAB, 40023, 1.0), False, "is_open(lab, 40023, 1.0)")
    t.equal(t.call("scan", LAB, list(range(40015, 40030)), 0.5), [40021, 40022, 40025], "scan(lab, 40015-40029, 0.5)")
    t.equal(t.call("grab_banner", LAB, 40021, 2.0), FTP, "grab_banner(lab, 40021, 2.0)")
    t.equal(t.call("collect", LAB, [40021, 40022, 40023], 1.0),
            [{"port": 40021, "banner": FTP}, {"port": 40022, "banner": SSH}], "collect(lab, [40021, 40022, 40023], 1.0)")


M7_2 = Mission(
    id="7.2", title="Capstone: scan and banners", concept="reusing your code", minilab=True, timeout=40,
    why="You already wrote a scanner and a banner grabber. Real tools are mostly old pieces, joined well.",
    example=[
        ("findings = []", "collect() builds a list of dicts, one per open port."),
        ("for port in [40021, 40022]:", "In recon.py this list comes from scan()."),
        ('    found = {"port": port, "banner": "..."}', "In recon.py: grab_banner(host, port, timeout)."),
        ("    findings.append(found)", ""),
        ("print(findings)", "A list of dicts is easy to turn into a report later."),
    ],
    task=[
        "Do the TODO 7.2 parts: is_open(), scan() and grab_banner(). Copy them from",
        "  workspace/unit4 and adjust: here every one takes a timeout argument.",
        'Then collect(): one {"port", "banner"} dict per open port, in port order.',
    ],
    file=FILE,
    check=check_7_2,
    hints=(
        "scan() here has no workers argument: just use max_workers=100. collect() loops over scan(host, ports, timeout).",
        'findings = []\nfor port in scan(host, ports, timeout):\n    findings.append({"port": port, "banner": grab_banner(host, port, max(timeout, 2))})\nreturn findings',
    ),
    learned="Copy, adapt, test: reuse is how tools get built fast.",
    run_it=RUN_IT,
)

# --------------------------------------------------------------------- 7.3

def check_7_3(t):
    t.load()
    t.equal(t.call("web_info", LAB, 40080, 3.0), WEB, "web_info(lab, 40080, 3.0)")
    t.equal(t.call("web_info", LAB, 40023, 1.0), None, "web_info(lab, 40023): closed port gives None")
    t.equal(t.call("collect", LAB, [40080], 1.0), [{"port": 40080, "banner": "", "web": WEB}],
            'collect(lab, [40080], 1.0) adds "web"')


M7_3 = Mission(
    id="7.3", title="Capstone: web info", concept="requests + regex", minilab=True, timeout=40,
    why="Web ports deserve more than a banner: the status, the Server header and the page title tell you what's running.",
    example=[
        ("import re, requests", ""),
        ('r = requests.get("http://127.0.0.1:40080/", timeout=3)', ""),
        ('m = re.search(r"<title>(.*?)</title>", r.text, re.IGNORECASE | re.DOTALL)',
         ".*? matches as little as possible. DOTALL lets it cross line breaks."),
        ('print(m.group(1).strip() if m else "")', "A one-line if/else: the title, or \"\" if there's none."),
        ("try:", ""),
        ('    requests.get("http://127.0.0.1:40023/", timeout=1)', "A closed port..."),
        ("except requests.RequestException as err:", "...raises one of requests' errors. This catches them all."),
        ('    print("failed:", type(err).__name__)', ""),
    ],
    task=[
        'web_info(host, port, timeout): {"status", "server", "title"}, or None if the request fails.',
        'In collect(): if the port is in WEB_PORTS, add found["web"] = web_info(...).',
    ],
    file=FILE,
    check=check_7_3,
    hints=(
        "Wrap requests.get in try/except requests.RequestException: return None. Then build the dict like 5.2, plus the title.",
        'return {"status": r.status_code, "server": r.headers.get("Server", ""),\n        "title": m.group(1).strip() if m else ""}',
    ),
    learned="Catch a library's base exception (requests.RequestException) to handle every way a request can fail.",
    run_it=RUN_IT,
)

# --------------------------------------------------------------------- 7.4

FINDINGS = [
    {"port": 40021, "banner": FTP},
    {"port": 40080, "banner": "", "web": {"status": 200, "server": minilab.SERVER_HEADER, "title": "Mini-lab"}},
]


def check_7_4(t):
    t.load()
    text = t.call("build_report", "127.0.0.1", FINDINGS)
    t.must(isinstance(text, str) and text, "build_report() returns text", f"got {text!r}")
    t.check("# Recon report: 127.0.0.1" in text, 'has "# Recon report: 127.0.0.1"', "")
    t.check("| 40021 | 220 (vsFTPd 2.3.4) |" in text, "table row: | 40021 | 220 (vsFTPd 2.3.4) |", "")
    t.check("| 40080 | - |" in text, "empty banner shows as -", "Use  f['banner'] or '-'")
    t.check("## Web" in text and minilab.SERVER_HEADER in text and "Mini-lab" in text, "## Web lists server and title", "")
    out = t.tmp() / "recon.md"
    code, _ = t.call_output("main", [LAB, "-p", "40015-40085", "-o", str(out), "-t", "1"])
    t.equal(code, 0, "main(['127.0.0.1', '-p', '40015-40085', '-o', ...]) returns 0")
    t.must(out.exists(), "main() wrote the -o file", "If args.out is set, open it with \"w\" and write the text.")
    report = out.read_text()
    t.check(all(f"| {p} |" in report for p in (40021, 40022, 40025, 40080)), "report lists all 4 open mini-lab ports", "")
    t.check(minilab.TITLE in report, "report includes the web page title", "")
    t.show_markdown("Your recon report (mini-lab)", report)


def vm_7_4(t, target):
    t.load()
    out = Path(f"reports/recon_{target}.md")
    code, err = t.soft_call("main", [target, "-o", str(out)])
    if err:
        t.say(err)
    if out.exists():
        t.say(f"Saved to {out}")
        t.show_markdown(f"Recon report: {target}", out.read_text())
    else:
        t.say(f"main() returned {code}, no report written.")


M7_4 = Mission(
    id="7.4", title="Capstone: the report", concept="putting it all together", minilab=True, timeout=60,
    why="The report is the deliverable. Everything you found, in a form someone else can read and act on.",
    example=[
        ("from datetime import datetime", ""),
        ('print(f"Generated: {datetime.now():%Y-%m-%d %H:%M}")', "The format after : inside {} shapes the date."),
        ('rows = [{"port": 21, "banner": "220 (vsFTPd 2.3.4)"}, {"port": 80, "banner": ""}]', ""),
        ("for f in rows:", ""),
        ("    print(f\"| {f['port']} | {f['banner'] or '-'} |\")", 'x or "-" gives "-" when x is empty.'),
    ],
    task=[
        "build_report(target, findings): markdown with the title, Generated line,",
        "  | Port | Banner | table, and a ## Web section (see the TODO).",
        "Finish main(): parse ports, collect, build the report, print it, write it to --out.",
    ],
    file=FILE,
    check=check_7_4,
    hints=(
        "Same pattern as 2.6: build a list of lines, then return \"\\n\".join(lines) + \"\\n\".",
        "ports = parse_ports(args.ports)\nfindings = collect(ip, ports, args.timeout)\ntext = build_report(ip, findings)\n"
        "print(text)\nif args.out:\n    with open(args.out, \"w\") as f:\n        f.write(text)\nreturn 0",
    ),
    learned="You built a scoped recon tool from your own parts. Run it on your VM: [v], or from the terminal.",
    vm=vm_7_4, vm_note="Runs your recon.py on ports 1-1024 of your VM and saves reports/recon_<ip>.md.",
    vm_timeout=400,
    run_it="python workspace/unit7/recon.py 192.168.56.101 -o reports/recon.md",
)

UNIT = Unit(
    number=7, title="Capstone",
    intro="Your own recon tool: scope check, threaded scan, banners, web info and a markdown report.",
    steps=[M7_1, M7_2, M7_3, M7_4],
)
