"""PyHack Lab: the interactive terminal app."""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import socket
import subprocess
import sys

from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__, content, minilab, runner, safety
from .model import Drill, Mission, Quiz
from .progress import Progress
from .ui import (ACCENT, ask, bar, clear, code, confirm, console, example_view, header, hint_block, keys, note,
                 pause, show_result, small_table)

LETTERS = "abcd"
KIND_TAG = {"write": "write code", "fix": "fix code", "read": "read code", "quiz": "quiz"}


def tag(step) -> str:
    return f"{KIND_TAG[step.label]} · {step.concept}"


class App:
    def __init__(self):
        self.progress = Progress()
        self.lab: minilab.MiniLab | None = None

    # ================================================================ main loop

    def run(self) -> None:
        if self.progress.warning:
            note(self.progress.warning, "yellow")
            pause()
        try:
            while self.home():
                pass
        except (KeyboardInterrupt, EOFError):
            console.print()
        finally:
            if self.lab:
                self.lab.stop()
            console.print("Progress saved. Pick up where you left off any time: python pyhack.py", style="grey62")

    def resume_step(self):
        current = self.progress.current
        steps = content.STEPS
        if current and current.upper() in content.BY_ID:
            start = steps.index(content.get(current))
            for step in steps[start:] + steps[:start]:
                if not self.progress.is_done(step.id):
                    return step
        for step in steps:
            if not self.progress.is_done(step.id):
                return step
        return None

    def home(self) -> bool:
        clear()
        console.print(Panel(Text.assemble(("PyHack Lab", f"bold {ACCENT}"), ("   Python through a pentester's lens", "grey62")),
                            box=box.ROUNDED, border_style=ACCENT, expand=False))
        total = len(content.STEPS)
        done = self.progress.count_done(s.id for s in content.STEPS)
        console.print(Text.assemble("  ", bar(done, total), (f"  {done}/{total} steps done", "grey62")))
        console.print(Text.assemble(("  Lab: ", "grey62"), self.lab_status()))
        console.print()
        step = self.resume_step()
        if step is None:
            console.print("  You've finished every step. Replay anything from the path map.", style="green")
            next_label = "path map"
        else:
            unit = content.UNIT_OF[step.id]
            console.print(Text.assemble(("  Next: ", "grey62"), (f"Unit {unit.number} · {unit.title}", "grey70")))
            console.print(Text.assemble("        ", (f"{step.id}  {step.title}", "bold"), (f"   {tag(step)}", "grey50")))
            next_label = f"continue {step.id}"
        console.print()
        keys([("Enter", next_label), ("p", "path map"), ("l", "lab settings"),
              ("s", "stop mini-lab" if self.lab else "start mini-lab"), ("q", "quit")])
        choice = ask().lower()
        if choice == "q":
            return False
        if choice == "p" or (choice == "" and step is None):
            self.path_map()
        elif choice == "l":
            self.lab_settings()
        elif choice == "s":
            self.toggle_minilab()
        elif choice == "":
            self.play_from(step)
        else:
            self.open_by_id(choice)
        return True

    def lab_status(self) -> Text:
        lab = safety.load_lab()
        text = Text()
        target = lab.get("target") or ""
        if not target:
            text.append("VM target not set ([l] to set it)", style="yellow")
        else:
            try:
                safety.check_target(target)
                text.append(f"VM {target} ✓", style="green")
            except safety.TargetRefused:
                text.append(f"VM {target} ✗ refused ([l] to fix)", style="red")
        running = self.lab is not None or minilab.is_running()
        text.append("   mini-lab ", style="grey62")
        text.append("running" if running else "off", style="green" if running else "grey50")
        return text

    def toggle_minilab(self) -> None:
        if self.lab:
            self.lab.stop()
            self.lab = None
            return
        try:
            lab = minilab.MiniLab().start()
        except RuntimeError as err:
            note(str(err), "red")
            pause()
            return
        if lab.external:
            note("The mini-lab is already running in another terminal.", "yellow")
            pause()
        else:
            self.lab = lab

    def open_by_id(self, text: str) -> None:
        try:
            self.play_from(content.get(text))
        except KeyError:
            pass

    # ================================================================ path map

    def path_map(self) -> None:
        while True:
            clear()
            header("Path", "Learning path")
            table = Table(box=None, show_header=False, padding=(0, 2, 0, 1))
            for unit in content.UNITS:
                ids = [s.id for s in unit.steps]
                done = self.progress.count_done(ids)
                mark = "✓" if done == len(ids) else " "
                table.add_row(Text(str(unit.number), style=f"bold {ACCENT}"), unit.title, bar(done, len(ids), 12),
                              Text(f"{done}/{len(ids)} {mark}", style="grey62"))
            console.print(table)
            console.print()
            keys([("1-7", "open a unit"), ("Enter", "back")])
            choice = ask()
            if not choice:
                return
            if choice.isdigit() and 1 <= int(choice) <= len(content.UNITS):
                if self.unit_view(content.UNITS[int(choice) - 1]):
                    return
            else:
                try:
                    self.play_from(content.get(choice))
                    return
                except KeyError:
                    pass

    def unit_view(self, unit) -> bool:
        """Returns True if a step was played (so the map closes)."""
        while True:
            clear()
            header(f"Unit {unit.number}", unit.title)
            note(unit.intro)
            console.print()
            current = self.resume_step()
            table = Table(box=None, show_header=False, padding=(0, 2, 0, 1))
            for step in unit.steps:
                if self.progress.is_done(step.id):
                    mark = Text("✓", style="green")
                elif current is not None and step.id == current.id:
                    mark = Text("▶", style=ACCENT)
                else:
                    mark = Text("·", style="grey50")
                table.add_row(mark, Text(step.id, style="bold"), step.title, Text(KIND_TAG[step.label], style="grey50"))
            console.print(table)
            console.print()
            keys([("id", f"open a step (like {unit.steps[0].id})"), ("Enter", "back")])
            choice = ask()
            if not choice:
                return False
            ids = [s.id.upper() for s in unit.steps]
            for candidate in (choice, f"{unit.number}.{choice}"):
                if candidate.upper() in ids:
                    self.play_from(content.get(candidate))
                    return True

    # ================================================================ playing steps

    def play_from(self, step) -> None:
        while step is not None:
            if self.play(step) != "next":
                return
            step = content.next_step(step)
        clear()
        console.print(Panel("You finished the whole path, including your own recon tool.\n"
                            "Keep going: extend recon.py (UDP? HTTPS? a --json flag?) and re-run it on your VM.",
                            title="Done", border_style="green"))
        pause()

    def play(self, step) -> str:
        self.progress.set_current(step.id)
        unit = content.UNIT_OF[step.id]
        if step is unit.steps[0] and not self.progress.is_done(step.id):
            if not self.unit_intro(unit):
                return "menu"
        if isinstance(step, Mission):
            return self.play_mission(step)
        if isinstance(step, Drill):
            return self.play_drill(step)
        return self.play_quiz(step)

    def unit_intro(self, unit) -> bool:
        clear()
        header(f"Unit {unit.number}", unit.title)
        console.print(unit.intro)
        console.print()
        for step in unit.steps:
            console.print(Text.assemble((f"  {step.id:<5}", "grey50"), step.title))
        console.print()
        keys([("Enter", "start"), ("m", "menu")])
        return ask().lower() != "m"

    # ---------------------------------------------------------------- missions

    def mission_intro(self, m: Mission) -> None:
        clear()
        header(m.id, m.title, tag(m))
        console.print(Text.assemble(("Why: ", f"bold {ACCENT}"), m.why))
        console.print()
        console.print(Text("Example", style="bold"))
        console.print(example_view(m.example))
        if m.extra:
            title, rows = m.extra
            console.print(Text(title, style="bold"))
            console.print(small_table(rows))
        console.print()

    def task_screen(self, m: Mission) -> None:
        clear()
        header(m.id, m.title, tag(m))
        console.print(Text("Your turn", style="bold"))
        for line in m.task:
            console.print(Text.assemble(("  • " if not line.startswith("  ") else "    ", ACCENT), line.strip()))
        console.print()
        rel = runner.workspace_path(m).relative_to(runner.paths.home())
        console.print(Text.assemble(("File  ", "grey50"), (str(rel), "bold")))
        if m.run_it:
            console.print(Text.assemble(("Run   ", "grey50"), (m.run_it, "grey70")))
        if m.minilab:
            note("      (the check starts the mini-lab for you)", "grey50")
        console.print()
        self.mission_keys(m)

    def mission_keys(self, m: Mission) -> None:
        pairs = [("c", "check"), ("o", "open file"), ("h", "hint"), ("e", "example"), ("t", "task")]
        if m.vm:
            pairs.append(("v", "try on VM"))
        pairs.append(("x", "reset file"))
        if self.progress.is_done(m.id):
            pairs.append(("n", "next"))
        pairs.append(("m", "menu"))
        keys(pairs)

    def run_example(self, m: Mission) -> None:
        try:
            with console.status("Running the example..."):
                res = runner.run(m, "example")
        except KeyboardInterrupt:
            note("Stopped.", "yellow")
            return
        show_result(res, "example output")

    def example_loop(self, m: Mission) -> bool:
        """Why + example screen. True = go to the task, False = back to the menu."""
        self.mission_intro(m)
        while True:
            keys([("Enter", "got it, show my task"), ("r", "run the example"), ("m", "menu")])
            choice = ask().lower()
            if choice == "m":
                return False
            if choice == "r":
                self.run_example(m)
            elif choice == "":
                return True

    def play_mission(self, m: Mission) -> str:
        runner.ensure_workspace_file(m)
        if not self.example_loop(m):
            return "menu"
        self.task_screen(m)
        while True:
            choice = ask().lower()
            if choice == "c":
                if self.check_mission(m):
                    self.progress.mark_done(m.id)
                    outcome = self.after_pass(m)
                    if outcome != "stay":
                        return outcome
                    self.task_screen(m)
                else:
                    console.print()
                    self.mission_keys(m)
            elif choice == "h":
                self.hint(m.id, m.hints, lambda: code(runner.solution_path(m).read_text(), numbers=True))
                self.mission_keys(m)
            elif choice == "e":
                if not self.example_loop(m):
                    return "menu"
                self.task_screen(m)
            elif choice == "r":
                self.run_example(m)
                self.mission_keys(m)
            elif choice in ("t", ""):
                self.task_screen(m)
            elif choice == "o":
                self.open_editor(runner.workspace_path(m))
                self.task_screen(m)
                note("Saved? Press [c] to check.", ACCENT)
            elif choice == "v":
                self.try_vm(m)
                self.mission_keys(m)
            elif choice == "x":
                self.reset_file(m)
                self.mission_keys(m)
            elif choice == "n" and self.progress.is_done(m.id):
                return "next"
            elif choice == "m":
                return "menu"
            else:
                self.mission_keys(m)

    def check_mission(self, m: Mission) -> bool:
        clear()
        header(m.id, m.title, "checking")
        try:
            with console.status("Running your code..."):
                res = runner.run(m, "check")
        except KeyboardInterrupt:
            note("Stopped.", "yellow")
            return False
        show_result(res)
        return bool(res.get("passed"))

    def after_pass(self, m: Mission) -> str:
        console.print(Panel(Text.assemble(("Mission complete. ", "bold green"), m.learned),
                            border_style="green", box=box.ROUNDED))
        while True:
            pairs = [("Enter", "next")]
            if m.vm:
                pairs.append(("v", "try it on your VM"))
            pairs += [("s", "stay here"), ("m", "menu")]
            keys(pairs)
            choice = ask().lower()
            if choice == "":
                return "next"
            if choice == "m":
                return "menu"
            if choice == "s":
                return "stay"
            if choice == "v" and m.vm:
                self.try_vm(m)

    def try_vm(self, m: Mission) -> None:
        if not m.vm:
            note("This mission has no VM step.", "grey62")
            return
        if not self.progress.is_done(m.id):
            note("Pass the check on the mini-lab first, then try your VM.", "yellow")
            return
        target = safety.load_lab().get("target") or ""
        if not target:
            note("Set your Metasploitable IP first: [m] menu, then [l] lab settings.", "yellow")
            return
        try:
            ip = safety.check_target(target)
        except safety.TargetRefused as err:
            note(f"Refused: {err}", "red")
            return
        console.print(Text.assemble(("VM  ", "grey50"), (ip, "bold"), ("   ", ""), (m.vm_note, "grey70")))
        if not confirm(f"Run your code against {ip}?"):
            return
        try:
            with console.status(f"Running against {ip}... (Ctrl-C to stop)"):
                res = runner.run(m, "vm", target=ip)
        except KeyboardInterrupt:
            note("Stopped.", "yellow")
            return
        show_result(res, f"on your VM ({ip})")

    def reset_file(self, m: Mission) -> None:
        path = runner.workspace_path(m)
        shared = [s.id for s in content.STEPS if isinstance(s, Mission) and s.file == m.file]
        warning = f" (this file is shared by {', '.join(shared)})" if len(shared) > 1 else ""
        if confirm(f"Replace {path.name} with the starter{warning}? A .bak copy is kept."):
            runner.reset_workspace_file(m)
            note("Reset. Your old version is saved next to it as .py.bak", "green")

    def open_editor(self, path) -> None:
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or ("nano" if shutil.which("nano") else "vi")
        try:
            subprocess.call([*shlex.split(editor), str(path)])
        except OSError:
            note(f"Couldn't start {editor}. Open {path} in any editor, save, then press [c].", "yellow")

    # ---------------------------------------------------------------- hints

    def hint(self, step_id: str, hints: tuple[str, str], answer) -> None:
        level = self.progress.hint_level(step_id)
        if level < 2:
            level += 1
            self.progress.set_hint_level(step_id, level)
        elif level == 2:
            if confirm("Both hints are out. Show the full answer?"):
                level = 3
                self.progress.set_hint_level(step_id, level)
        for i in range(1, min(level, 2) + 1):
            console.print(hint_block(i, hints[i - 1]))
        if level >= 3:
            console.print(Panel(answer(), title="the answer · read it, then type it yourself", title_align="left",
                                border_style="magenta"))

    # ---------------------------------------------------------------- drills

    def drill_screen(self, d: Drill) -> None:
        clear()
        header(d.id, d.title, tag(d))
        console.print(Panel(code(d.code, numbers=True), border_style="grey35", box=box.ROUNDED, expand=False))
        console.print(Text(d.question, style="bold"))
        for i, choice in enumerate(d.choices):
            console.print(Text.assemble((f"  {LETTERS[i]}) ", f"bold {ACCENT}"), choice))
        console.print()

    def play_drill(self, d: Drill) -> str:
        self.drill_screen(d)
        if d.own_words:
            mine = ask("In your own words, what does it do? [grey50](Enter to skip)[/] ")
            if mine:
                note("Hold that thought. Now pick the closest answer.", "grey62")
        wrong = 0
        while True:
            answer_key = "a-" + LETTERS[len(d.choices) - 1] if d.choices else "line number"
            keys([(answer_key, "answer"), ("h", "hint"), ("m", "menu")])
            choice = ask().lower()
            if choice == "m":
                return "menu"
            if choice == "h":
                self.hint(d.id, d.hints, lambda: Text(self.drill_answer(d)))
                if self.progress.hint_level(d.id) >= 3:
                    return self.drill_done(d, revealed=True)
                continue
            if d.choices:
                if len(choice) != 1 or choice not in LETTERS[: len(d.choices)]:
                    continue
                correct = LETTERS.index(choice) == d.answer
            else:
                if not choice.isdigit():
                    continue
                correct = int(choice) in d.answer_lines
            if correct:
                return self.drill_done(d)
            wrong += 1
            note("Not quite." + (" Try [h] for a hint." if wrong >= 2 else " Read it again, line by line."), "red")

    def drill_answer(self, d: Drill) -> str:
        if d.choices:
            return f"{LETTERS[d.answer]}) {d.choices[d.answer]}"
        return "line " + " or ".join(str(n) for n in sorted(d.answer_lines))

    def drill_done(self, d: Drill, revealed: bool = False) -> str:
        if not revealed:
            console.print(Text("Correct.", style="bold green"))
        console.print(Panel(d.explain, border_style="green", box=box.ROUNDED))
        if d.fixed:
            console.print(Text("Fixed:", style="bold"))
            console.print(code(d.fixed))
        self.progress.mark_done(d.id, revealed=revealed)
        keys([("Enter", "next"), ("m", "menu")])
        return "menu" if ask().lower() == "m" else "next"

    # ---------------------------------------------------------------- quizzes

    def play_quiz(self, q: Quiz) -> str:
        while True:
            score = 0
            for number, question in enumerate(q.questions, 1):
                clear()
                header(q.id, q.title, f"question {number} of {len(q.questions)}")
                console.print(Text(question.prompt, style="bold"))
                if question.code:
                    console.print(code(question.code))
                for i, choice in enumerate(question.choices):
                    console.print(Text.assemble((f"  {LETTERS[i]}) ", f"bold {ACCENT}"), choice))
                console.print()
                keys([("a-" + LETTERS[len(question.choices) - 1], "answer"), ("m", "menu")])
                while True:
                    choice = ask().lower()
                    if choice == "m":
                        return "menu"
                    if len(choice) == 1 and choice in LETTERS[: len(question.choices)]:
                        break
                right = question.choices[question.answer]
                if LETTERS.index(choice) == question.answer:
                    score += 1
                    console.print(Text("✓ Right. ", style="bold green").append(question.explain, style="grey70"))
                else:
                    console.print(Text(f"✗ It's {LETTERS[question.answer]}) {right}. ", style="bold red")
                                  .append(question.explain, style="grey70"))
                pause()
            self.progress.record_quiz(q.id, score, len(q.questions))
            clear()
            header(q.id, q.title, "result")
            passed = score >= q.pass_mark
            style = "green" if passed else "yellow"
            console.print(Text(f"{score} / {len(q.questions)}", style=f"bold {style}"))
            if passed:
                self.progress.mark_done(q.id, score=score)
                note("Passed. Nice work.", "green")
                keys([("Enter", "next"), ("r", "retake"), ("m", "menu")])
            else:
                note(f"You need {q.pass_mark} to pass. Retake it, or move on and come back later.", "yellow")
                keys([("r", "retake"), ("Enter", "move on"), ("m", "menu")])
            choice = ask().lower()
            if choice == "m":
                return "menu"
            if choice != "r":
                return "next"

    # ================================================================ lab settings

    def lab_settings(self) -> None:
        while True:
            clear()
            header("Lab", "Lab settings")
            lab = safety.load_lab()
            rows = Table(box=None, show_header=False, padding=(0, 2, 0, 1))
            try:
                safety.validate_subnet(lab["subnet"], lab)
                subnet_state = Text("✓ looks like a host-only network", style="green")
            except safety.TargetRefused as err:
                subnet_state = Text(f"✗ {err}", style="red")
            target = lab.get("target") or ""
            if not target:
                target_state = Text("not set: use your Metasploitable VM's IP", style="yellow")
            else:
                try:
                    safety.check_target(target)
                    target_state = Text("✓ inside your lab", style="green")
                except safety.TargetRefused as err:
                    target_state = Text(f"✗ {err}", style="red")
            rows.add_row("Subnet", Text(lab["subnet"], style="bold"), subnet_state)
            rows.add_row("Target", Text(target or "-", style="bold"), target_state)
            console.print(rows)
            console.print()
            note("Every exercise may touch only localhost and this subnet. Anything else is refused.")
            self.show_interfaces(lab)
            console.print()
            keys([("s", "set subnet"), ("t", "set target"), ("c", "connection test"), ("Enter", "back")])
            choice = ask().lower()
            if choice == "":
                return
            if choice == "s":
                value = ask("Host-only subnet (like 192.168.56.0/24): ")
                if value:
                    try:
                        net = safety.validate_subnet(value, lab)
                        lab["subnet"] = str(net)
                        safety.save_lab(lab)
                    except safety.TargetRefused as err:
                        note(f"Refused: {err}", "red")
                        pause()
            elif choice == "t":
                value = ask("Metasploitable IP (run `ip a` on the VM to see it): ")
                if value:
                    try:
                        ip = safety.check_target(value)
                        lab["target"] = ip
                        safety.save_lab(lab)
                    except safety.TargetRefused as err:
                        note(f"Refused: {err}", "red")
                        pause()
            elif choice == "c":
                self.connection_test(target)
                pause()

    def show_interfaces(self, lab: dict) -> None:
        nets = safety.local_networks()
        if not nets:
            return
        default_ifaces = safety.default_route_ifaces()
        try:
            lab_net = safety.validate_subnet(lab["subnet"], lab)
        except safety.TargetRefused:
            lab_net = None
        table = Table(title="This machine's networks", title_justify="left", title_style="grey62",
                      box=box.SIMPLE, show_header=False, padding=(0, 2, 0, 1))
        for iface, addr in nets:
            if addr.ip.is_loopback:
                why = Text("loopback (mini-lab lives here)", style="grey50")
            elif iface in default_ifaces:
                why = Text("default route: your real network. Not this one.", style="yellow")
            elif lab_net is not None and addr.ip in lab_net:
                why = Text("your lab subnet ✓", style="green")
            else:
                why = Text("no default route: could be host-only", style="grey62")
            table.add_row(iface, str(addr), why)
        console.print(table)

    def connection_test(self, target: str) -> None:
        try:
            ip = safety.check_target(target)
        except safety.TargetRefused as err:
            note(f"Refused: {err}", "red")
            return
        for port in (21, 22, 80):
            try:
                with socket.create_connection((ip, port), timeout=1.5):
                    note(f"  {ip}:{port} open ✓", "green")
            except OSError as err:
                note(f"  {ip}:{port} {type(err).__name__}", "grey62")
        note("Nothing open? Check the VM is running and both VMs use the same host-only adapter.", "grey50")


# ==================================================================== command line

def cli_check(step_id: str) -> int:
    """Non-interactive: run one mission's check and print the result."""
    try:
        step = content.get(step_id)
    except KeyError:
        console.print(f"No step called {step_id}.")
        return 2
    if not isinstance(step, Mission):
        console.print(f"{step.id} is a {step.label}, run it in the app.")
        return 2
    runner.ensure_workspace_file(step)
    with console.status("Running your code..."):
        res = runner.run(step, "check")
    show_result(res)
    return 0 if res.get("passed") else 1


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 10):
        print("PyHack Lab needs Python 3.10 or newer.")
        return 1
    parser = argparse.ArgumentParser(prog="pyhack", description="PyHack Lab: learn Python through a pentester's lens")
    parser.add_argument("--version", action="version", version=f"PyHack Lab {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("minilab", help="run the practice services on 127.0.0.1 until Ctrl-C")
    check = sub.add_parser("check", help="check one mission without the menus, e.g. pyhack check 1.3")
    check.add_argument("step")
    args = parser.parse_args(argv)
    if args.command == "minilab":
        minilab.main()
        return 0
    if args.command == "check":
        return cli_check(args.step)
    App().run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
