"""Unit 6: Automation: CLIs, subprocess and nmap."""

import os
import sys

from ..model import Drill, Mission, Question, Quiz, Unit

# --------------------------------------------------------------------- 6.1

def check_6_1(t):
    t.load()
    t.equal(t.call("parse_ports", "22,80,8000-8002"), [22, 80, 8000, 8001, 8002], 'parse_ports("22,80,8000-8002")')
    t.equal(t.call("parse_ports", " 22, 22 ,21"), [21, 22], 'parse_ports(" 22, 22 ,21"): sorted, no duplicates')
    t.equal(t.call("parse_ports", "1-3,2"), [1, 2, 3], 'parse_ports("1-3,2")')
    for bad in ["ssh", "0", "70000", "80-", "100-90", "1-70000"]:
        t.raises(ValueError, "parse_ports", bad)


M6_1 = Mission(
    id="6.1", title="Parse a port spec", concept="ranges + raise",
    why="Every scanner takes ports like 22,80,8000-8100. Parsing that is your tool's first real feature.",
    example=[
        ('spec = "22,80,8000-8002"', ""),
        ('for part in spec.split(","):', '"22", then "80", then "8000-8002"'),
        ('    if "-" in part:', ""),
        ('        lo, hi = part.split("-")', 'Unpack two values at once: "8000" and "8002".'),
        ("        print(list(range(int(lo), int(hi) + 1)))", "range() stops BEFORE its end, so +1 to include 8002."),
        ("try:", ""),
        ('    raise ValueError("bad port: 99999")', "raise throws your own error, with a clear message."),
        ("except ValueError as err:", "`as err` gives you the error object."),
        ('    print("caught:", err)', ""),
    ],
    task=[
        'parse_ports(spec): "22,80,8000-8002" gives [22, 80, 8000, 8001, 8002].',
        "Sorted, no duplicates (a set helps).",
        'Raise ValueError for junk, ports outside 1-65535, or backwards ranges like "100-90".',
    ],
    file="unit6/m1_ports.py",
    check=check_6_1,
    hints=(
        'int("ssh") already raises ValueError for you. You only need to raise for out-of-range ports and lo > hi.',
        "if lo > hi:\n    raise ValueError(f\"backwards range: {part}\")\n...\nfor port in ports:\n"
        "    if not 1 <= port <= 65535:\n        raise ValueError(f\"bad port: {port}\")",
    ),
    learned="Validate input early and raise clear errors. Your users (you, at 2am) will thank you.",
    run_it="python workspace/unit6/m1_ports.py",
)

# --------------------------------------------------------------------- 6.2

def check_6_2(t):
    t.load()
    parser = t.call("build_parser")
    args, err = t.attempt(parser.parse_args, ["10.0.0.1"])
    t.must(err is None, "parse_args(['10.0.0.1']) works", f"argparse said: {err!r}. Is target a positional argument?")
    t.equal(getattr(args, "target", None), "10.0.0.1", "args.target")
    t.equal(getattr(args, "ports", None), "1-1024", "args.ports default")
    t.equal(getattr(args, "timeout", None), 0.5, "args.timeout default (a float)")
    t.equal(getattr(args, "workers", None), 100, "args.workers default (an int)")
    args, err = t.attempt(parser.parse_args, ["x", "-p", "22,80", "-t", "2", "--workers", "10"])
    t.must(err is None, "parse_args with -p, -t and --workers works", f"argparse said: {err!r}")
    t.equal((args.ports, args.timeout, args.workers), ("22,80", 2.0, 10), "-p 22,80 -t 2 --workers 10")
    t.check(type(args.timeout) is float and type(args.workers) is int, "type= converts the values",
            "Add type=float to --timeout and type=int to --workers.")
    _, err = t.attempt(parser.parse_args, [])
    t.check(isinstance(err, SystemExit), "no target means an argparse error", "target should be required (positional).")
    code, out = t.run_script(["--help"])
    t.check(code == 0 and "--ports" in out, "--help works when you run the file", f"exit code {code}")


M6_2 = Mission(
    id="6.2", title="A real command-line tool", concept="argparse",
    why="Real tools take arguments: `portscan 192.168.56.101 -p 1-1024`. argparse gives you --help, defaults and errors for free.",
    example=[
        ("import argparse", ""),
        ('parser = argparse.ArgumentParser(description="Say hi to a host")', "The parser describes your tool's arguments."),
        ('parser.add_argument("host")', "Positional: no dashes, required."),
        ('parser.add_argument("-p", "--port", type=int, default=22)', "Optional flag. type=int converts it; default if left out."),
        ('parser.add_argument("-v", "--verbose", action="store_true")', "A switch: True if given, else False."),
        ('args = parser.parse_args(["127.0.0.1", "-p", "40022"])',
         "Normally parse_args() reads the real command line. Here we hand it a list to try it."),
        ("print(args.host, args.port, args.verbose)", "127.0.0.1 40022 False"),
    ],
    task=[
        "In build_parser(), add: target (positional), -p/--ports (default \"1-1024\"),",
        "  -t/--timeout (float, default 0.5), --workers (int, default 100).",
        "Then try it: python workspace/unit6/m2_cli.py --help",
    ],
    file="unit6/m2_cli.py",
    check=check_6_2,
    hints=(
        "One parser.add_argument(...) line per argument, just like the example. Names with -- become args.name.",
        'parser.add_argument("-t", "--timeout", type=float, default=0.5)\nparser.add_argument("--workers", type=int, default=100)',
    ),
    learned="argparse turns a script into a tool: arguments, defaults, types and --help in a few lines.",
    run_it="python workspace/unit6/m2_cli.py --help",
)

# --------------------------------------------------------------------- 6.3

def check_6_3(t):
    t.load()
    cmd = t.call("nmap_cmd", "192.168.56.101", "1-1024", "reports/scan.xml")
    t.must(isinstance(cmd, list) and cmd, "nmap_cmd() returns a list", f"got {cmd!r}")
    t.check(cmd[0] == "nmap" and cmd[-1] == "192.168.56.101", "starts with nmap, ends with the target", f"got {cmd!r}")
    t.check("-sV" in cmd, "has -sV (detect versions)", f"got {cmd!r}")
    ok_p = "-p" in cmd and cmd.index("-p") + 1 < len(cmd) and cmd[cmd.index("-p") + 1] == "1-1024"
    ok_x = "-oX" in cmd and cmd.index("-oX") + 1 < len(cmd) and cmd[cmd.index("-oX") + 1] == "reports/scan.xml"
    t.check(ok_p and ok_x, "-p and -oX are each followed by their value", f"got {cmd!r}")
    code, out = t.call("run", [sys.executable, "-c", "print('hi')"])
    t.check(code == 0 and isinstance(out, str) and out.strip() == "hi", "run(a command that prints hi) gives (0, 'hi')",
            f"got ({code!r}, {out!r}). Use capture_output=True, text=True.")
    code, _ = t.call("run", [sys.executable, "-c", "import sys; sys.exit(3)"])
    t.equal(code, 3, "run(a command that fails) gives its return code")
    t.check("shell=True" not in t.source().replace(" ", ""), "no shell=True", "Pass a list and leave shell off.")


def vm_6_3(t, target):
    t.load()
    cmd = t.call("nmap_cmd", target, "21-25,80", "reports/vm_quick.xml")
    t.say("$ " + " ".join(cmd))
    result, err = t.soft_call("run", cmd)
    if err:
        t.say(err)
        if "FileNotFoundError" in err:
            t.say("nmap isn't installed: sudo apt install nmap")
        return
    code, out = result
    t.say(f"exit code {code}")
    for line in out.strip().splitlines()[-14:]:
        t.say(line)


M6_3 = Mission(
    id="6.3", title="Run nmap from Python", concept="subprocess.run",
    why="Don't rewrite nmap, drive it. subprocess runs other programs and hands you their output.",
    example=[
        ("import subprocess", ""),
        ('cmd = ["whoami"]', "A command is a LIST: the program first, then each argument."),
        ("result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)",
         "Run it and wait. Capture output as text. timeout so it can't hang."),
        ("print(result.returncode)", "0 = success. Anything else = something went wrong."),
        ("print(result.stdout.strip())", "What it printed: your username."),
        ('print(subprocess.run(["id"], capture_output=True, text=True).stdout)', "Your user and groups, like on a fresh shell."),
    ],
    task=[
        "nmap_cmd(target, ports, xml_out): return  nmap -sV -p <ports> -oX <xml_out> <target>  as a list.",
        "run(cmd, timeout=600): run it, return (return code, stdout as text).",
        "No shell=True. You'll see why in the next drill.",
    ],
    file="unit6/m3_subprocess.py",
    check=check_6_3,
    hints=(
        "nmap_cmd is a one-line list. run is the example's subprocess.run line, then return two things.",
        'return ["nmap", "-sV", "-p", ports, "-oX", xml_out, target]\n'
        "result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)\nreturn result.returncode, result.stdout",
    ),
    learned="subprocess.run with a list runs any tool safely; returncode and stdout tell you how it went.",
    vm=vm_6_3, vm_note="Runs a quick nmap -sV on ports 21-25 and 80 (about 20 seconds). Needs nmap.",
    vm_timeout=300,
    run_it="python workspace/unit6/m3_subprocess.py",
)

# --------------------------------------------------------------------- 6.D7

D6_1 = Drill(
    id="6.D7", title="What could go wrong?", concept="command injection",
    code="""import subprocess

def quick_scan(target):
    subprocess.run(f"nmap -F {target}", shell=True)

quick_scan(input("Target: "))""",
    question="Someone types this at the prompt:\n  192.168.56.101; rm -rf ~\nWhat happens?",
    choices=[
        "nmap complains about a bad target",
        "The shell runs nmap, then deletes your home folder",
        "Python refuses the semicolon",
    ],
    answer=1,
    explain="shell=True hands the whole string to the shell, and `;` starts a new command. That's command injection. "
            'Pass a list instead: subprocess.run(["nmap", "-F", target]). Then the whole input is ONE argument, '
            "and nmap just rejects it as a bad hostname.",
    fixed='    subprocess.run(["nmap", "-F", target])',
    hints=("What does a ; mean to a shell like bash?", "shell=True means: give this whole string to bash to run."),
)

# --------------------------------------------------------------------- 6.4

def check_6_4(t):
    t.load()
    found = t.call("parse_nmap", "data/nmap_sample.xml")
    t.must(isinstance(found, list), "parse_nmap() returns a list", f"got {type(found).__name__}")
    t.equal(len(found), 12, "12 open ports (6667 is filtered, so it's left out)")
    t.equal(found[:1], [{"host": "192.168.56.101", "port": 21, "proto": "tcp", "service": "ftp",
                         "product": "vsftpd", "version": "2.3.4"}], "first entry (port 21)")
    by_port = {d.get("port"): d for d in found if isinstance(d, dict)}
    t.check(111 in by_port and by_port[111].get("product") == "", "a missing product becomes \"\" (port 111)",
            f"got {by_port.get(111)!r}. Use service.get(\"product\", \"\").")
    t.check([d.get("port") for d in found] == sorted(by_port), "sorted by port number (as ints)",
            "Convert portid with int(), then sort with key=lambda svc: svc[\"port\"].")


def vm_6_4(t, target):
    t.load()
    for path in [f"reports/nmap_{target}.xml", "reports/vm_quick.xml"]:
        if os.path.exists(path):
            t.say(f"From {path}:")
            found, err = t.soft_call("parse_nmap", path)
            for svc in found or []:
                t.say(f"   {svc['port']}/{svc['proto']}  {svc['service']}  {svc['product']} {svc['version']}")
            if err:
                t.say(err)
            return
    t.say("No VM scan saved yet. Press [v] on mission 6.3 first.")


M6_4 = Mission(
    id="6.4", title="Parse nmap's XML", concept="ElementTree",
    why="nmap -oX output is structured. Parse it instead of scraping screen text, and you can sort, filter and report however you like.",
    example=[
        ("import xml.etree.ElementTree as ET", ""),
        ('root = ET.parse("data/nmap_sample.xml").getroot()', "Load the file. root is the outer <nmaprun> tag."),
        ('host = root.find("host")', "find(): the first child tag with that name."),
        ('print(host.find("address").get("addr"))', '.get() reads an attribute: addr="192.168.56.101"'),
        ('for port in host.iter("port"):', "iter(): every <port> tag inside, however deep."),
        ('    state = port.find("state").get("state")', ""),
        ('    print(port.get("portid"), state, port.find("service").get("name"))', ""),
    ],
    task=[
        "parse_nmap(path): one dict per OPEN port, sorted by port:",
        '  host, port (int), proto, service, product, version.',
        'Attributes that aren\'t there become "" (try port 111).',
    ],
    file="unit6/m4_nmap_xml.py",
    check=check_6_4,
    hints=(
        'Loop like the example. Skip ports whose state isn\'t "open". .get("product", "") gives "" when it\'s missing.',
        'found.append({"host": addr, "port": int(port.get("portid")), "proto": port.get("protocol"),\n'
        '              "service": service.get("name", ""), "product": service.get("product", ""),\n'
        '              "version": service.get("version", "")})',
    ),
    learned="find, iter and get cover most XML. Structured output beats scraping text every time.",
    vm=vm_6_4, vm_note="Parses the XML your VM scan saved in 6.3 (or 6.5).",
    run_it="python workspace/unit6/m4_nmap_xml.py",
)

# --------------------------------------------------------------------- 6.5

def check_6_5(t):
    t.load()
    code, out = t.call_output("main", ["8.8.8.8", "--xml", "data/nmap_sample.xml"])
    t.check(isinstance(code, int) and code != 0, "main(['8.8.8.8', ...]) returns non-zero", f"returned {code!r}")
    t.check("refused" in out.lower() and "21/tcp" not in out, "it prints Refused and does nothing else",
            f"printed: {out.strip()[:120]!r}")
    code, out = t.call_output("main", ["127.0.0.1", "--xml", "data/nmap_sample.xml"])
    t.equal(code, 0, "main(['127.0.0.1', '--xml', sample]) returns 0")
    t.check("21/tcp" in out and "vsftpd 2.3.4" in out, "prints 21/tcp ... vsftpd 2.3.4", f"printed: {out.strip()[:160]!r}")
    t.check("8180/tcp" in out and "6667" not in out, "prints 8180 and skips filtered 6667", "")
    t.check(sum("/tcp" in line for line in out.splitlines()) == 12, "one line per open port (12)", "")


def vm_6_5(t, target):
    t.load()
    result, err = t.soft_call("main", [target])
    t.say(err or f"main() returned {result}")
    for line in t.output().strip().splitlines()[-20:]:
        t.say(line)


M6_5 = Mission(
    id="6.5", title="One command: scan to summary", concept="putting it together",
    why="Glue it together: one command checks the target is in your lab, runs nmap (or reads saved XML) and prints a clean summary.",
    example=[
        ("from pyhacklab.safety import require_lab_target, TargetRefused", "The lab's safety check, for your own tools."),
        ('for target in ["127.0.0.1", "8.8.8.8"]:', ""),
        ("    try:", ""),
        ('        print("ok:", require_lab_target(target))', "Returns the IP if it's localhost or in your host-only subnet."),
        ("    except TargetRefused as err:", "Anything else raises TargetRefused, with the reason."),
        ('        print("refused:", err)', ""),
    ],
    task=[
        "Fill in main() following its 3 TODOs.",
        "Refuse targets outside the lab: print Refused, return 1.",
        "Use --xml if given, else run nmap. Print  21/tcp  ftp  vsftpd 2.3.4  lines; return 0.",
    ],
    file="unit6/m5_summary.py",
    check=check_6_5,
    hints=(
        "TODO 1 is the example's try/except with `return 1`. For TODO 3, loop over parse_nmap(xml_path) and print an f-string.",
        "xml_path = args.xml\nif xml_path is None:\n    xml_path = f\"reports/nmap_{ip}.xml\"\n    run(nmap_cmd(ip, args.ports, xml_path))\n"
        "for svc in parse_nmap(xml_path):\n    print(f\"{svc['port']}/{svc['proto']}  {svc['service']}  {svc['product']} {svc['version']}\")",
    ),
    learned="Check scope first, then act. A tool that refuses out-of-scope targets protects you from typos.",
    vm=vm_6_5, vm_note="Runs your main() for real: nmap -sV on ports 1-1024. Takes a minute or two. Needs nmap.",
    vm_timeout=900,
    run_it="python workspace/unit6/m5_summary.py 127.0.0.1 --xml data/nmap_sample.xml",
)

Q6 = Quiz(id="6.Q", title="Unit 6 quiz", questions=[
    Question("Why pass a list to subprocess.run instead of a string with shell=True?",
             ["It's faster", "Input can't be turned into extra shell commands", "nmap needs lists"], 1,
             "No shell means no ; or && tricks. Each list item is exactly one argument."),
    Question("result.returncode == 0 means...", ["it failed", "it succeeded", "it timed out"], 1,
             "By convention, 0 is success and anything else is an error."),
    Question('add_argument("-t", type=float, default=0.5), and the user gives no -t.\nargs.t is...', ["None", '"0.5"', "0.5"], 2,
             "The default is used as-is: the float 0.5."),
    Question('In ElementTree, elem.get("portid") reads...', ["a child tag", "an attribute", "the text inside"], 1,
             "get() reads attributes. find() and iter() find child tags."),
    Question("Why check the target against your lab subnet before scanning?",
             ["nmap needs it", "Scanning systems you don't own or have permission for is illegal, and the check catches typos",
              "It makes scans faster"], 1,
             "Permission first, every time. Code that enforces scope protects you from mistakes."),
])

UNIT = Unit(
    number=6, title="Automation",
    intro="Command-line tools with argparse, running nmap with subprocess, and parsing its XML.",
    steps=[M6_1, M6_2, M6_3, D6_1, M6_4, M6_5, Q6],
)
