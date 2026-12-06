# PyHack Lab

Learn Python through a penetration tester's lens, in 15-minute missions.
You see a short example, explained line by line, then write or fix the code yourself.
The app runs your code and tells you exactly what passed and what didn't.

Every exercise targets **only localhost or your own Metasploitable 2 VM** on a VirtualBox host-only network.

---

## Safety first

- **Scope check.** Targets must be `127.0.0.1` or inside your host-only subnet (default `192.168.56.0/24`). Everything else is refused.
- **Subnet check.** The subnet itself must be private, no wider than `/16`, and must not contain your default gateway. That stops you pointing it at your home or office network by mistake.
- **Safety net.** When the app runs your code, a Python audit hook watches every socket connection and every program launch (like `nmap`). Anything aimed outside the lab is blocked, even if your code has a bug.
- **No exploitation.** This course covers recon, parsing and tooling. It never attacks services.

Only test systems you own or have written permission to test.

---

## Setup on Kali

```bash
sudo apt update && sudo apt install -y python3-venv nmap git
git clone https://github.com/ghostmoon123123-lab/Python-security-.git
cd Python-security-
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python pyhack.py
```

Next time, just:

```bash
cd Python-security-
source .venv/bin/activate
python pyhack.py
```

Needs Python 3.10 or newer (Kali ships newer).

### Lab network (VirtualBox)

1. In VirtualBox, give **both** Kali and Metasploitable an adapter on the same **Host-only Adapter** (usually `vboxnet0`).
2. Keep Kali's NAT adapter too if you want internet on Kali.
3. On Metasploitable, log in and run `ifconfig` to see its IP (often `192.168.56.101`).
4. In PyHack Lab, press `l` (lab settings), then `t`, and enter that IP.
   The settings screen lists Kali's own networks and marks which one is your real network.

You don't need the VM to start. Units 1 to 3 use practice files, and Units 4 to 7 check your code against the **mini-lab** (below). The VM is where you try your code for real.

---

## How it works

| You see | What it is |
|---|---|
| **write code** / **fix code** | A mission. Why it matters, an example with each line explained, then your task in a file under `workspace/`. |
| **read code** | A drill. Find the bug, or say what a script does. |
| **quiz** | 3 to 5 quick questions, every few missions. |

Mission keys:

| Key | Does |
|---|---|
| `c` | check your code |
| `o` | open your file in your editor (`$EDITOR`, or nano) |
| `h` | hint: a nudge, then a bigger hint, then the answer if you ask for it |
| `e` / `r` | see the example again / run it |
| `v` | try your code on your VM (after it passes on the mini-lab) |
| `x` | reset your file to the starter (a `.bak` copy is kept) |
| `m` | back to the menu |

You can also edit files in any editor (VS Code, mousepad) and press `c` in the app.

Progress saves to `progress.json` after every step. Quit any time (`q` or Ctrl-C) and you'll resume where you stopped.

---

## The path

| Unit | You learn | Using |
|---|---|---|
| 1. Python core | variables, strings, lists, dicts, loops, functions, files, errors | port lists, log lines |
| 2. Parsing | regex, Counter, sets, writing reports | SSH auth logs, web server logs |
| 3. Encoding and hashing | bytes vs str, hex, base64, hashlib, what hashes are *not* for | banners, magic bytes, Basic Auth, checksums |
| 4. Networking | sockets, banner grabbing, raw HTTP, a threaded port scanner | mini-lab, then your VM |
| 5. Web | requests, status codes, headers, robots.txt, a crawler | mini-lab, then Metasploitable's web apps |
| 6. Automation | argparse, subprocess, nmap, XML parsing | nmap against your VM |
| 7. Capstone | your own recon tool with a markdown report | everything above |

---

## The mini-lab

A tiny Metasploitable look-alike that runs on `127.0.0.1`, so checks work offline and always give the same answer.

| Port | Service |
|---|---|
| 40021 | FTP-style banner |
| 40022 | SSH-style banner |
| 40025 | SMTP-style banner |
| 40080 | web server with a few pages |
| 40023 | closed (nothing there) |

Checks start it for you. To run your own scripts against it, press `s` on the home screen, or run it in a second terminal:

```bash
python pyhack.py minilab
```

---

## Your files

| Path | What |
|---|---|
| `workspace/` | your code, one file per mission |
| `reports/` | reports and scan output your code writes |
| `progress.json` | where you are, hints used, quiz scores |
| `lab.json` | your subnet and VM target |
| `data/` | practice logs and files (all made up) |

Run your own files from the project folder, so paths like `data/auth.log` work:

```bash
python workspace/unit2/m3_rank_ips.py
```

In your own tools, use the same scope check the app uses:

```python
from pyhacklab.safety import require_lab_target, TargetRefused

try:
    ip = require_lab_target("192.168.56.101")
except TargetRefused as err:
    print("Refused:", err)
```

---

## Troubleshooting

- **"Target refused"**: open lab settings (`l`). Is the subnet your host-only one? Is the target inside it?
- **"your default gateway ... is inside"**: that subnet is a real network. Pick the host-only one. Only if you're certain it's host-only, add `"allow_gateway_in_subnet": true` to `lab.json`.
- **VM steps time out**: is Metasploitable running, and on the same host-only adapter? Use `c` (connection test) in lab settings.
- **"mini-lab can't start"**: something else is using ports 40021 to 40080. Run `ss -ltnp | grep 400` to see what.
- **`nmap` not found**: `sudo apt install nmap`.
- **`ModuleNotFoundError: pyhacklab`**: activate the venv first: `source .venv/bin/activate`.

Check one mission without the menus: `python pyhack.py check 2.3`

---

## For tinkerers

```bash
pip install pytest
python -m pytest          # every answer passes, every starter fails, safety rules hold
python tools/make_data.py # regenerate the practice data
```

Layout: `pyhacklab/content/unitN.py` holds each unit's lessons and checks. Starter and answer files live in `pyhacklab/content/starters/` and `solutions/`. Your code runs in a separate process (`pyhacklab/harness.py`) with the safety net (`pyhacklab/guard.py`) switched on.
