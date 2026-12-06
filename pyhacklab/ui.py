"""Small rich helpers so every screen looks the same and stays short."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

console = Console(highlight=False)
THEME = "monokai"
ACCENT = "cyan"
OUTPUT_LINES = 12


def code(text: str, numbers: bool = False) -> Syntax:
    return Syntax(text, "python", theme=THEME, background_color="default",
                  line_numbers=numbers, word_wrap=True, dedent=False)


def clear() -> None:
    console.clear()


def header(step_id: str, title: str, tag: str = "") -> None:
    line = Text()
    line.append(f" {step_id} ", style=f"bold black on {ACCENT}")
    line.append(f"  {title}", style="bold")
    if tag:
        line.append(f"   {tag}", style="grey50")
    console.print(line)
    console.print()


def keys(pairs: list[tuple[str, str]]) -> None:
    line = Text()
    for key, label in pairs:
        line.append(f"[{key}]", style=f"bold {ACCENT}")
        line.append(f" {label}   ", style="grey62")
    console.print(line)


def ask(prompt: str = "") -> str:
    text = console.input(f"[bold {ACCENT}]›[/] {prompt}")
    return text.strip()


def pause(message: str = "Press Enter to go on") -> None:
    console.input(f"[grey50]{message}[/] ")


def confirm(question: str) -> bool:
    return ask(f"{question} [grey50](y/N)[/] ").lower() in ("y", "yes")


def note(text: str, style: str = "grey62") -> None:
    console.print(Text(text, style=style))  # plain text: [c]-style keys must show as-is


def bar(done: int, total: int, width: int = 20) -> Text:
    filled = round(width * done / total) if total else 0
    text = Text("█" * filled, style=ACCENT)
    text.append("░" * (width - filled), style="grey35")
    return text


def hint_block(level: int, text: str) -> Panel:
    title = "nudge" if level == 1 else "bigger hint"
    body = code(text) if "\n" in text else Text(text)
    return Panel(body, title=f"hint {level} · {title}", title_align="left", border_style="yellow", box=box.ROUNDED)


def example_view(rows: list[tuple[str, str]]):
    """Code on the left, plain English on the right (or underneath on narrow screens)."""
    widest = max(len(line) for code_text, _ in rows for line in code_text.splitlines())
    if console.width >= widest + 44:
        table = Table(box=None, show_header=False, padding=(0, 2, 0, 0), expand=False)
        table.add_column(no_wrap=True, width=widest + 1)
        table.add_column(style="grey70")
        for code_text, meaning in rows:
            table.add_row(code(code_text), meaning)
        return table
    parts = []
    for code_text, meaning in rows:
        parts.append(code(code_text))
        if meaning:
            parts.append(Text(f"   ↳ {meaning}", style="grey62"))
    return Group(*parts)


def small_table(rows: list[tuple[str, str]]) -> Table:
    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2, 0, 1))
    table.add_column(style=f"bold {ACCENT}", no_wrap=True)
    table.add_column(style="grey70")
    for left, right in rows:
        table.add_row(left, right)
    return table


def output_panel(text: str, title: str = "your output") -> Panel | None:
    lines = text.rstrip("\n").splitlines()
    if not lines:
        return None
    hidden = len(lines) - OUTPUT_LINES
    shown = lines[-OUTPUT_LINES:]
    if hidden > 0:
        shown.insert(0, f"... ({hidden} earlier lines)")
    return Panel(Text("\n".join(shown)), title=title, title_align="left", border_style="grey35", box=box.ROUNDED)


def show_result(res: dict, output_title: str = "your output") -> None:
    """Render what the harness sent back: checks, crash, output, extras."""
    if "timeout" in res:
        console.print(Panel(
            f"Your code ran for over {res['timeout']}s and was stopped.\n"
            "An endless loop? A socket or request with no timeout?",
            title="Timed out", title_align="left", border_style="red"))
        return
    if "internal_error" in res:
        console.print(Panel(Text(res["internal_error"][-1500:]), title="PyHack Lab hit a problem (not your fault)",
                            title_align="left", border_style="red"))
        return
    for check in res.get("checks", []):
        if check["ok"]:
            console.print(Text("  ✓ ", style="bold green").append(check["label"], style="green"))
        else:
            console.print(Text("  ✗ ", style="bold red").append(check["label"], style="red"))
            if check.get("hint"):
                console.print(Text(f"      {check['hint']}", style="yellow"))
    err = res.get("error")
    if err:
        body = Text()
        if err.get("line"):
            body.append(f"line {err['line']}: ", style="bold")
            body.append(f"{err.get('code', '')}\n", style=ACCENT)
        body.append(f"{err['type']}: ", style="bold red")
        body.append(f"{err['msg']}\n")
        if err.get("tip"):
            body.append(f"Tip: {err['tip']}", style="yellow")
        console.print(Panel(body, title="Your code stopped with an error", title_align="left", border_style="red"))
    said = res.get("said") or []
    if said:
        console.print(Panel(Text("\n".join(said)), title=output_title, title_align="left", border_style=ACCENT))
    else:
        panel = output_panel(res.get("stdout", ""), output_title)
        if panel:
            console.print(panel)
    for show in res.get("shows", []):
        body = Markdown(show["body"]) if show["kind"] == "markdown" else Text(show["body"])
        console.print(Panel(body, title=show["title"], title_align="left", border_style="green"))
