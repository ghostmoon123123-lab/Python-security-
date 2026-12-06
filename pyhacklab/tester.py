"""The checker toolkit.

Mission checks receive a Tester `t`. It loads your file, calls your
functions with your prints captured, and records each result. This all
runs inside the harness process, never inside the app itself.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import runpy
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path

from . import paths
from .guard import LabSafetyError


class Abort(Exception):
    """Stop checking: something earlier failed, later results would be noise."""


TIPS = {
    "SyntaxError": "Python couldn't read this line. Check colons, brackets, quotes and commas.",
    "IndentationError": "Indentation is off. Lines inside a def/if/for need 4 more spaces than the line above.",
    "NameError": "Python doesn't know that name. Check the spelling, or define it before using it.",
    "TypeError": "A value is the wrong type for what you're doing (like str + int). Check what each variable holds.",
    "IndexError": "That list position doesn't exist. Lists start at [0]; the last item is [-1].",
    "KeyError": "That key isn't in the dict. Use d.get(key) or check `if key in d` first.",
    "AttributeError": "That value doesn't have that method or attribute. Check its type and the spelling.",
    "ValueError": "Right type, bad value (like int('ssh')).",
    "ZeroDivisionError": "You divided by zero.",
    "UnicodeDecodeError": "Those bytes aren't valid text. Try .decode(errors='replace').",
    "FileNotFoundError": "Path not found. Paths are relative to the project folder (e.g. data/auth.log). "
    "If it's a program like nmap, install it: sudo apt install nmap",
    "ConnectionRefusedError": "Nothing is listening on that port (closed).",
    "TimeoutError": "Nothing answered in time. A silent port, or HTTP waiting for you to speak first?",
    "ConnectTimeout": "Couldn't connect in time. Is the target up and on the host-only network?",
    "ReadTimeout": "Connected, but no reply in time.",
    "ConnectionError": "Couldn't connect. Right host and port? Is the mini-lab or VM up?",
    "MissingSchema": "URLs need http:// at the front.",
    "RecursionError": "A function keeps calling itself forever.",
    "ModuleNotFoundError": "That module isn't installed or the name is misspelled.",
    "ParseError": "That isn't valid XML. Is it the right file?",
    "JSONDecodeError": "That isn't valid JSON. Is it the right file?",
    "OSError": "The operating system said no: a network or file problem.",
}


def short(value, limit: int = 120) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def describe(exc: BaseException, file: Path | None) -> dict:
    """Turn an exception into a friendly dict, pointing at the learner's line."""
    line = code = None
    if isinstance(exc, SyntaxError):
        msg = exc.msg
        if exc.filename and file and Path(exc.filename).resolve() == file:
            line, code = exc.lineno, (exc.text or "").rstrip()
    else:
        msg = str(exc)
        for frame in traceback.extract_tb(exc.__traceback__):
            if file and Path(frame.filename).resolve() == file:
                line, code = frame.lineno, frame.line
    tip = ""
    for cls in type(exc).__mro__:
        if cls.__name__ in TIPS:
            tip = TIPS[cls.__name__]
            break
    return {"type": type(exc).__name__, "msg": msg, "line": line, "code": code or "", "tip": tip}


def friendly(err: BaseException) -> str:
    """A one-line description of an error, short enough for a table row."""
    name = type(err).__name__
    msg = str(err)
    if len(msg) > 80:
        tip = next((TIPS[c.__name__] for c in type(err).__mro__ if c.__name__ in TIPS), "")
        msg = tip or msg[:77] + "..."
    return f"{name}: {msg}"


class Tester:
    def __init__(self, file: Path | None = None):
        self.file = Path(file).resolve() if file else None
        self.checks: list[dict] = []
        self.out = io.StringIO()
        self.error: dict | None = None
        self.shows: list[dict] = []
        self.said: list[str] = []
        self.mod = None
        self._tmp: Path | None = None

    # ------------------------------------------------------------ running code

    @contextlib.contextmanager
    def _capture(self, sink=None):
        sink = sink or self.out
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            yield

    def _record(self, err: BaseException) -> None:
        if isinstance(err, LabSafetyError):
            self.error = {
                "type": "Blocked by the lab safety net",
                "msg": str(err),
                "line": None,
                "code": "",
                "tip": "Point your code at 127.0.0.1 (mini-lab) or your lab VM.",
            }
        elif isinstance(err, SystemExit):
            self.error = {"type": "SystemExit", "msg": f"your code called sys.exit({err.code})",
                          "line": None, "code": "",
                          "tip": 'Only exit inside `if __name__ == "__main__":`.'}
        else:
            self.error = describe(err, self.file)

    def _run(self, fn, sink=None):
        try:
            with self._capture(sink):
                return fn()
        except KeyboardInterrupt:
            raise
        except BaseException as err:  # noqa: BLE001 - learner code can raise anything
            self._record(err)
            raise Abort from None

    def rel(self) -> str:
        try:
            return str(self.file.relative_to(paths.home()))
        except ValueError:
            return str(self.file)

    def load(self):
        """Import the learner's file (its top-level prints are captured)."""
        if self.mod is not None:
            return self.mod
        if self.file is None or not self.file.exists():
            self.fail(f"can't find {self.rel()}. Open the mission again to recreate it.")
        spec = importlib.util.spec_from_file_location("learner", self.file)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["learner"] = mod
        self._run(lambda: spec.loader.exec_module(mod))
        self.mod = mod
        return mod

    def source(self) -> str:
        return self.file.read_text(encoding="utf-8") if self.file and self.file.exists() else ""

    def output(self) -> str:
        return self.out.getvalue()

    def func(self, name: str):
        mod = self.load()
        fn = getattr(mod, name, None)
        if fn is None:
            self.fail(f"there's no function named {name}(). Check the spelling on its def line.")
        if not callable(fn):
            self.fail(f"{name} exists but isn't a function.")
        return fn

    def var(self, name: str):
        mod = self.load()
        if not hasattr(mod, name):
            self.fail(f"there's no variable named {name}.")
        return getattr(mod, name)

    def call(self, name: str, *args, **kwargs):
        fn = self.func(name)
        return self._run(lambda: fn(*args, **kwargs))

    def attempt(self, fn, *args, **kwargs):
        """Run fn; return (value, None) or (None, the exception). Never stops the check,
        except for the safety net, which always does."""
        try:
            with self._capture():
                return fn(*args, **kwargs), None
        except KeyboardInterrupt:
            raise
        except LabSafetyError as err:
            self._record(err)
            raise Abort from None
        except BaseException as err:  # noqa: BLE001 - includes SystemExit from argparse
            return None, err

    def soft_call(self, name: str, *args, **kwargs):
        """Call a learner function; on error return (None, "short message") instead of stopping.

        For VM runs, where one closed port shouldn't end the whole run.
        """
        value, err = self.attempt(self.func(name), *args, **kwargs)
        return value, (friendly(err) if err is not None else "")

    def call_output(self, name: str, *args, **kwargs):
        """Like call(), but also return just the text this call printed."""
        start = len(self.out.getvalue())
        value = self.call(name, *args, **kwargs)
        return value, self.out.getvalue()[start:]

    def timed(self, fn):
        start = time.perf_counter()
        result = fn()
        return result, time.perf_counter() - start

    def run_script(self, argv: list[str]) -> tuple[int, str]:
        """Run the learner's file as `python file argv...`. Returns (exit code, output)."""
        sink = io.StringIO()
        old_argv = sys.argv
        sys.argv = [str(self.file), *argv]
        code = 0
        try:
            with self._capture(sink):
                runpy.run_path(str(self.file), run_name="__main__")
        except SystemExit as err:
            code = err.code if isinstance(err.code, int) else (0 if err.code is None else 1)
            if not isinstance(err.code, (int, type(None))):
                sink.write(str(err.code) + "\n")
        except KeyboardInterrupt:
            raise
        except BaseException as err:  # noqa: BLE001
            self.out.write(sink.getvalue())
            self._record(err)
            raise Abort from None
        finally:
            sys.argv = old_argv
        self.out.write(sink.getvalue())
        return code, sink.getvalue()

    def tmp(self) -> Path:
        if self._tmp is None:
            self._tmp = Path(tempfile.mkdtemp(prefix="pyhack-"))
        return self._tmp

    def cleanup(self) -> None:
        if self._tmp is not None:
            shutil.rmtree(self._tmp, ignore_errors=True)

    # ------------------------------------------------------------ recording

    def check(self, ok, label: str, hint: str = "") -> bool:
        self.checks.append({"ok": bool(ok), "label": label, "hint": "" if ok else hint})
        return bool(ok)

    def equal(self, got, want, label: str) -> bool:
        ok = got == want
        if ok and isinstance(want, bool) != isinstance(got, bool):
            ok = False  # True == 1 in Python; we want the real thing
        return self.check(ok, label, f"expected {short(want)}, got {short(got)}")

    def must(self, ok, label: str, hint: str = "") -> None:
        if not self.check(ok, label, hint):
            raise Abort

    def must_equal(self, got, want, label: str) -> None:
        if not self.equal(got, want, label):
            raise Abort

    def fail(self, label: str, hint: str = ""):
        self.checks.append({"ok": False, "label": label, "hint": hint})
        raise Abort

    def raises(self, exc_type, name: str, *args) -> bool:
        """Check that calling name(*args) raises exc_type."""
        fn = self.func(name)
        label = f"{name}({', '.join(short(a, 40) for a in args)}) raises {exc_type.__name__}"
        try:
            with self._capture():
                result = fn(*args)
        except exc_type:
            return self.check(True, label)
        except LabSafetyError as err:
            self._record(err)
            raise Abort from None
        except Exception as err:  # noqa: BLE001
            return self.check(False, label, f"it raised {type(err).__name__}: {err}")
        return self.check(False, label, f"it returned {short(result)} instead")

    def say(self, line: str = "") -> None:
        """A line for the 'on your VM' panel."""
        self.said.append(line)

    def show_markdown(self, title: str, text: str) -> None:
        self.shows.append({"kind": "markdown", "title": title, "body": text})

    def show_text(self, title: str, text: str) -> None:
        self.shows.append({"kind": "text", "title": title, "body": text})

    def result(self) -> dict:
        passed = bool(self.checks) and self.error is None and all(c["ok"] for c in self.checks)
        return {
            "checks": self.checks,
            "stdout": self.out.getvalue(),
            "error": self.error,
            "shows": self.shows,
            "said": self.said,
            "passed": passed,
        }
