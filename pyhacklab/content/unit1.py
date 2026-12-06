"""Unit 1: Python core, with security-flavored data."""

import re

from ..model import Drill, Mission, Question, Quiz, Unit

# --------------------------------------------------------------------- 1.1

def check_1_1(t):
    t.load()
    t.equal(t.var("host"), "192.168.56.101", "host")
    port = t.var("port")
    t.check(port == 22 and type(port) is int, "port is the number 22",
            f"port is {port!r}. Numbers have no quotes: port = 22")
    t.equal(t.var("service"), "ssh", "service")
    t.check(re.search(r"\bf[\"']", t.source()), "uses an f-string",
            "Put an f right before the opening quote: f\"...{host}...\"")
    want = "Target: 192.168.56.101 port 22 (ssh)"
    t.check(want in t.output(), "prints the target line", f"expected the output to contain: {want}")


M1_1 = Mission(
    id="1.1", title="Name the target", concept="variables + f-strings",
    why="Every tool starts by holding its target in variables. Clear output lines are how you read results later.",
    example=[
        ('host = "127.0.0.1"', "A variable called host holds a string (text, in quotes)."),
        ("port = 40022", "port holds an int: a whole number. No quotes."),
        ('service = "ssh"', "Another string."),
        ('line = f"{host}:{port} is {service}"', "An f-string: f before the quote, then {name} drops a value in."),
        ("print(line)", "Shows: 127.0.0.1:40022 is ssh"),
        ("print(type(port), type(host))", "type() tells you what kind of value it is: int, str."),
    ],
    task=[
        'Set host to "192.168.56.101", port to 22 (a number), service to "ssh".',
        "Print exactly:  Target: 192.168.56.101 port 22 (ssh)",
        "Build that line with an f-string.",
    ],
    file="unit1/m1_target.py",
    check=check_1_1,
    hints=(
        "Text needs quotes, numbers don't. Inside an f-string, put each variable in { }.",
        'print(f"Target: {host} port {port} ({service})")',
    ),
    learned="Variables hold values. f-strings drop those values into text.",
    run_it="python workspace/unit1/m1_target.py",
)

# --------------------------------------------------------------------- 1.2

def check_1_2(t):
    t.load()
    a = "Failed password for root from 10.9.8.7 port 51122 ssh2"
    b = "Failed password for invalid user admin from 172.16.0.9 port 4444 ssh2"
    t.equal(t.call("get_ip", a), "10.9.8.7", "get_ip(root line)")
    t.equal(t.call("get_ip", b), "172.16.0.9", "get_ip('invalid user' line, where the words shift)")
    port = t.call("get_port", a)
    t.check(port == 51122 and type(port) is int, "get_port(root line) is the int 51122",
            f"got {port!r}. Wrap it in int() to turn text into a number.")
    t.equal(t.call("get_port", b), 4444, "get_port('invalid user' line)")


M1_2 = Mission(
    id="1.2", title="Pull the IP out of a log line", concept="strings: split + index",
    why="Brute-force attacks leave lines like 'Failed password for root from 10.9.8.7'. Pulling out the IP is step one of every log hunt.",
    example=[
        ('line = "Failed password for root from 10.9.8.7 port 51122 ssh2"', "One SSH log line, as a string."),
        ("parts = line.split()", "split() cuts on spaces and gives a list of words."),
        ("print(parts[0])", "Lists count from 0, so [0] is the first word: Failed"),
        ('spot = parts.index("from")', 'index() finds where the word "from" sits: position 4.'),
        ("print(parts[spot + 1])", 'The word after "from" is the IP: 10.9.8.7'),
    ],
    task=[
        "get_ip(line): return the word right after \"from\".",
        "get_port(line): return the word after \"port\", as an int.",
        "Don't count positions by hand. The 'invalid user' lines have extra words.",
    ],
    file="unit1/m2_log_ip.py",
    check=check_1_2,
    hints=(
        'Do what the example did, inside each function, and use `return` instead of print. For the port, look for "port".',
        'int("51122") turns text into a number: return int(parts[spot + 1])',
    ),
    learned="split() turns a line into words; index() finds a word, so you don't depend on fixed positions.",
    run_it="python workspace/unit1/m2_log_ip.py",
)

# --------------------------------------------------------------------- 1.3

def check_1_3(t):
    t.load()
    t.equal(t.call("port_summary", [445, 22, 80]), (3, 22, 445), "port_summary([445, 22, 80])")
    t.equal(t.call("port_summary", [8080]), (1, 8080, 8080), "port_summary([8080])")
    t.equal(t.call("is_web_open", [22, 443]), True, "is_web_open([22, 443])")
    t.equal(t.call("is_web_open", [21, 22]), False, "is_web_open([21, 22])")


M1_3 = Mission(
    id="1.3", title="Fix the port summary", concept="lists", kind="fix",
    why="Scanners hand you lists of ports. You'll sort them, count them and search them all the time.",
    example=[
        ("ports = [445, 22, 80]", "A list: values in [ ], kept in order."),
        ("ports.append(21)", "append() adds one item to the end."),
        ("print(len(ports))", "len() counts the items: 4"),
        ("ordered = sorted(ports)", "sorted() gives a NEW list, smallest first: [21, 22, 80, 445]"),
        ("print(ordered[0], ordered[-1])", "[0] is the first item, [-1] is the last: 21 445"),
        ("print(22 in ports)", "`in` asks: is it in the list? True"),
    ],
    task=[
        "The file has 3 bugs. Don't rewrite it, fix it.",
        "Check, read the error and the line number, fix one thing, check again.",
    ],
    file="unit1/m3_ports.py",
    check=check_1_3,
    hints=(
        "Two bugs are about list positions. One is a name that's spelled slightly wrong.",
        "The first item is ordered[0], the last is ordered[-1]. One line says `port` where it means `ports`.",
    ),
    learned="Lists start at [0], [-1] is the last item, and Python needs names spelled exactly.",
    run_it="python workspace/unit1/m3_ports.py",
)

# --------------------------------------------------------------------- 1.4

def check_1_4(t):
    t.load()
    scan = [(8180, "open"), (22, "open"), (23, "closed"), (80, "open"), (111, "filtered"), (3306, "open")]
    t.equal(t.call("open_low_ports", scan), [22, 80], "open_low_ports(scan)")
    t.equal(t.call("open_low_ports", [(25, "closed")]), [], "open_low_ports with nothing open")
    t.equal(t.call("first_open", scan), 8180, "first_open(scan)")
    t.equal(t.call("first_open", [(23, "closed"), (21, "open")]), 21, "first_open: skips closed ones")
    t.equal(t.call("first_open", [(23, "closed")]), None, "first_open: None when nothing is open")


M1_4 = Mission(
    id="1.4", title="Keep only the open ports", concept="for loops + if",
    why="A scan reports every port it tried. You only care about the open ones.",
    example=[
        ('results = [(21, "open"), (23, "closed"), (80, "open")]', "A list of pairs (tuples): (port, state)."),
        ("found = []", "An empty list to collect into."),
        ("for port, state in results:", "Loop over each pair, unpacking it into two variables."),
        ('    if state == "open":', "== compares. Indented lines are inside the loop."),
        ("        found.append(port)", "Keep the ones that match."),
        ("print(found)", "[21, 80]"),
    ],
    task=[
        "open_low_ports(results): open ports below 1024, sorted.",
        "first_open(results): the first open port, or None if none.",
    ],
    file="unit1/m4_open_ports.py",
    check=check_1_4,
    hints=(
        'Join two conditions with `and`: if state == "open" and port < 1024:',
        "In first_open, `return port` inside the loop stops right there. After the loop ends, return None.",
    ),
    learned="for loops visit every item; if filters; return inside a loop exits early.",
    run_it="python workspace/unit1/m4_open_ports.py",
)

# --------------------------------------------------------------------- 1.D1

D1_1 = Drill(
    id="1.D1", title="What does it print?", concept="break / continue",
    code="""ports = [21, 22, 23, 80, 443]
for port in ports:
    if port == 23:
        continue
    if port == 443:
        break
    print(port)""",
    question="What does this print?",
    choices=["21 22 23 80 443", "21 22 80", "21 22 80 443", "21 22"],
    answer=1,
    explain="`continue` skips the rest of this turn, so 23 isn't printed. `break` leaves the loop completely, so 443 never prints.",
    hints=(
        "`continue` means: skip to the next port.",
        "`break` means: stop the whole loop now, before the print.",
    ),
)

Q1_1 = Quiz(id="1.Q1", title="Checkpoint quiz", questions=[
    Question('port = "22"\nWhat type is port?', ["int", "str", "list"], 1,
             'Quotes make it text (str). int("22") would turn it into the number 22.'),
    Question("ports = [80, 22, 443]\nWhat is ports[1]?", ["80", "22", "443"], 1,
             "Lists count from 0: [0] is 80, [1] is 22."),
    Question('What does "a b c".split() give you?', ['"abc"', '["a", "b", "c"]', '("a", "b", "c")'], 1,
             "split() always returns a list of strings."),
    Question("Which one prints 10.0.0.5:22?\n(ip = \"10.0.0.5\", port = 22)",
             ['print("{ip}:{port}")', 'print(f"{ip}:{port}")', 'print(ip + ":" + port)'], 1,
             'Without the f, braces print literally. ip + ":" + port crashes: you can\'t add str and int.'),
])

# --------------------------------------------------------------------- 1.5

def check_1_5(t):
    t.load()
    t.equal(t.call("count_ips", ["a", "b", "a", "a"]), {"a": 3, "b": 1}, 'count_ips(["a", "b", "a", "a"])')
    t.equal(t.call("count_ips", []), {}, "count_ips([])")
    counts = {"203.0.113.50": 7, "192.0.2.77": 2, "198.51.100.23": 5}
    t.equal(t.call("repeat_offenders", counts, 5), ["198.51.100.23", "203.0.113.50"],
            "repeat_offenders(counts, 5)")
    t.equal(t.call("repeat_offenders", counts, 100), [], "repeat_offenders(counts, 100)")


M1_5 = Mission(
    id="1.5", title="Count who's knocking", concept="dicts",
    why="One failed login is a typo. Five hundred from one IP is an attack. Counting per IP shows you who.",
    example=[
        ("seen = {}", "An empty dict. A dict maps keys to values."),
        ('for ip in ["10.0.0.5", "10.0.0.9", "10.0.0.5"]:', "Loop over a few IPs."),
        ("    seen[ip] = seen.get(ip, 0) + 1", "get(ip, 0): the count so far, or 0 if new. Add 1, store it back."),
        ("print(seen)", "{'10.0.0.5': 2, '10.0.0.9': 1}"),
        ('print(seen["10.0.0.5"])', "Look up a value by its key: 2"),
        ("for ip, n in seen.items():", "items() gives (key, value) pairs to loop over."),
        ('    print(ip, "tried", n, "times")', ""),
    ],
    task=[
        "count_ips(ips): return a dict of ip -> count.",
        "repeat_offenders(counts, limit): IPs with count >= limit, sorted.",
    ],
    file="unit1/m5_count_ips.py",
    check=check_1_5,
    hints=(
        "count_ips is the example, wrapped in a function that returns the dict.",
        "repeat_offenders: loop over counts.items(), append ip when n >= limit, then return sorted(that list).",
    ),
    learned="Dicts map keys to values. d.get(key, 0) + 1 is the classic counting move.",
    run_it="python workspace/unit1/m5_count_ips.py",
)

# --------------------------------------------------------------------- 1.6

def check_1_6(t):
    t.load()
    t.equal(t.call("service_name", 22), "ssh", "service_name(22)")
    t.equal(t.call("service_name", 9999), "unknown", "service_name(9999): uses the default")
    t.equal(t.call("service_name", 9999, "?"), "?", 'service_name(9999, "?"): caller picks the default')
    t.equal(t.call("label", 3306), "3306/mysql", "label(3306)")
    t.equal(t.call("label", 1), "1/unknown", "label(1)")
    original = t.mod.service_name
    t.mod.service_name = lambda port, default="unknown": "SPY"
    try:
        result = t.call("label", 22)
    finally:
        t.mod.service_name = original
    t.check(result == "22/SPY", "label() calls service_name()",
            "label() should get the name by calling service_name(port), not repeat the lookup.")
    t.check('if __name__ == "__main__":' in t.source() or "if __name__ == '__main__':" in t.source(),
            "has an if __name__ == \"__main__\": block", "Add the block from the example at the bottom.")


M1_6 = Mission(
    id="1.6", title="Write your own functions", concept="def, parameters, defaults",
    why="Functions turn a trick you did once into a tool you can reuse in every script.",
    example=[
        ('SERVICES = {21: "ftp", 22: "ssh"}', "A dict from port to service. CAPS means 'treat as a constant'."),
        ('def service_for(port, default="?"):', 'def makes a function. default="?" is used if the caller leaves it out.'),
        ("    return SERVICES.get(port, default)", "return hands the answer back to whoever called it."),
        ("print(service_for(22))", "ssh"),
        ('print(service_for(9999))', "? (the default)"),
        ('print(service_for(9999, "unknown"))', "unknown: the caller chose a different default."),
        ('if __name__ == "__main__":', "This block runs only when you run the file directly, not when it's imported."),
        ('    print("running as a script")', ""),
    ],
    task=[
        'Write service_name(port, default="unknown").',
        'Write label(port), returning "22/ssh". It must call service_name().',
        'Add an if __name__ == "__main__": block that prints label() for 21, 22, 3306, 9999.',
    ],
    file="unit1/m6_functions.py",
    check=check_1_6,
    hints=(
        "service_name is the example with a different name. label returns an f-string with {port} and {service_name(port)}.",
        'def label(port):\n    return f"{port}/{service_name(port)}"',
    ),
    learned="def + return makes reusable tools. Defaults make parameters optional.",
    run_it="python workspace/unit1/m6_functions.py",
)

# --------------------------------------------------------------------- 1.7

def check_1_7(t):
    t.load()
    t.equal(t.call("read_targets", "data/targets.txt"), ["192.168.56.101", "192.168.56.102", "127.0.0.1"],
            "read_targets('data/targets.txt')")
    other = t.tmp() / "more.txt"
    other.write_text("\n\n# just a comment\n  10.0.0.1\n\n")
    t.equal(t.call("read_targets", str(other)), ["10.0.0.1"], "read_targets on another file")


M1_7 = Mission(
    id="1.7", title="Read a targets file", concept="files + with",
    why="Real tools read their targets from a file. Real files have blank lines, comments and stray spaces.",
    example=[
        ('with open("data/targets.txt") as f:', "Open the file. `with` closes it for you when the block ends."),
        ("    for line in f:", 'Each turn gives one line, including the "\\n" at its end.'),
        ("        clean = line.strip()", 'strip() removes spaces and "\\n" from both ends.'),
        ("        print(repr(line), '->', repr(clean))", "repr() shows the quotes, so you can SEE blank lines and spaces."),
    ],
    task=[
        "read_targets(path): return a list of targets.",
        'Strip each line. Skip blank lines and lines starting with "#".',
    ],
    file="unit1/m7_targets_file.py",
    check=check_1_7,
    hints=(
        "After stripping, a blank line is the empty string \"\", and `not \"\"` is True.",
        'Inside the loop: line = line.strip(), then  if not line or line.startswith("#"): continue',
    ),
    learned="with open(...) reads files safely. strip() and startswith() clean up messy lines.",
    run_it="python workspace/unit1/m7_targets_file.py",
)

# --------------------------------------------------------------------- 1.8

def check_1_8(t):
    t.load()
    t.equal(t.call("parse_port", "22"), 22, 'parse_port("22")')
    t.equal(t.call("parse_port", " 80 "), 80, 'parse_port(" 80 ")')
    t.equal(t.call("parse_port", "ssh"), None, 'parse_port("ssh")')
    t.equal(t.call("parse_port", ""), None, 'parse_port("")')
    t.equal(t.call("parse_port", "70000"), None, 'parse_port("70000"): too big')
    t.equal(t.call("parse_port", "0"), None, 'parse_port("0"): too small')
    t.equal(t.call("parse_all", ["22", " 80 ", "ssh", "70000", "", "443"]), [22, 80, 443], "parse_all(...)")


M1_8 = Mission(
    id="1.8", title="Don't crash on bad input", concept="try / except", kind="fix",
    why="Scan output and user input are messy. A tool that crashes on 'ssh' instead of 22 is useless mid-job.",
    example=[
        ('text = "ssh"', ""),
        ("try:", "Try the risky code..."),
        ("    port = int(text)", 'int("ssh") raises a ValueError.'),
        ("except ValueError:", "...and if that error happens, run this instead of crashing."),
        ("    port = None", "None means 'no value'."),
        ("print(port)", "None"),
        ("print(1 <= 70000 <= 65535)", "Chained comparison: is it between 1 and 65535? False"),
    ],
    task=[
        "parse_port(text): return the port, or None if it isn't a number from 1 to 65535.",
        "parse_all(items): keep only valid ports (drop the Nones).",
    ],
    file="unit1/m8_bad_input.py",
    check=check_1_8,
    hints=(
        "Wrap the int() call in try/except ValueError. Then check the range before returning.",
        "In parse_all: port = parse_port(item), then only append if port is not None.",
    ),
    learned="try/except turns a crash into a decision. Validate ranges, not just types.",
    run_it="python workspace/unit1/m8_bad_input.py",
)

# --------------------------------------------------------------------- 1.D2

D1_2 = Drill(
    id="1.D2", title="Find the bug", concept="hidden errors",
    code="""def load_ports(path):
    ports = []
    try:
        with open(path) as f:
            for line in f:
                ports.append(int(line))
    except:
        pass
    return ports""",
    question="load_ports('ports.txt') returns [] and prints nothing, but the file exists and has ports in it.\nWhich line hides the real problem? (type a line number)",
    answer_lines={7, 8},
    explain="A bare `except:` with `pass` swallows every error. Here a blank line made int() raise ValueError, "
            "and you never saw it. Catch the specific error and handle it, or let it crash so you can see it.",
    fixed="""            for line in f:
                line = line.strip()
                if line:
                    ports.append(int(line))""",
    hints=("Which line catches errors? Which line throws them away?", "`except:` catches everything, and `pass` does nothing about it."),
)

Q1_2 = Quiz(id="1.Q2", title="Unit 1 quiz", questions=[
    Question('counts = {"10.0.0.5": 3}\nWhat is counts.get("10.0.0.9", 0)?', ["KeyError", "0", "None"], 1,
             ".get() returns the default you give it when the key is missing."),
    Question("Why use `with open(...) as f`?", ["It's faster", "It closes the file for you", "It reads the whole file"], 1,
             "`with` closes the file when the block ends, even if an error happens."),
    Question('What does int("ssh") raise?', ["TypeError", "ValueError", "NameError"], 1,
             "Right type (a string), wrong value. That's a ValueError."),
    Question("A function with no return statement returns...", ["0", '""', "None"], 2,
             "Python functions return None unless you say otherwise."),
    Question('When does an  if __name__ == "__main__":  block run?',
             ["Always", "Only when you run that file directly", "Only when it's imported"], 1,
             "It lets one file be both a runnable script and an importable module."),
])

UNIT = Unit(
    number=1, title="Python core",
    intro="Variables, strings, lists, dicts, loops, functions, files and errors, using log lines and port lists.",
    steps=[M1_1, M1_2, M1_3, M1_4, D1_1, Q1_1, M1_5, M1_6, M1_7, M1_8, D1_2, Q1_2],
)
