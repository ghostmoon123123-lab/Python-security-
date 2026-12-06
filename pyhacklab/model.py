"""The shapes of learning content: missions, read-drills, quizzes, units."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Mission:
    """Write or fix code in a workspace file; the app checks it."""

    id: str
    title: str
    concept: str
    why: str  # the security reason, 1-2 short sentences
    example: list[tuple[str, str]]  # (code line, plain-English meaning)
    task: list[str]  # short bullet points
    file: str  # path inside workspace/, e.g. "unit1/m1_target.py"
    check: Callable  # check(t: Tester) -> None
    hints: tuple[str, str]  # nudge, bigger hint (tier 3 = the answer file)
    learned: str  # one-line takeaway shown after passing
    kind: str = "write"  # "write" or "fix"
    extra: tuple[str, list[tuple[str, str]]] | None = None  # (title, rows)
    minilab: bool = False  # start the mini-lab for checks and examples
    timeout: int = 20
    vm: Callable | None = None  # vm(t: Tester, target: str) -> None
    vm_note: str = ""
    vm_timeout: int = 120
    run_it: str = ""  # how to run the file yourself (shown on the task screen)

    @property
    def example_code(self) -> str:
        return "\n".join(code for code, _ in self.example)

    @property
    def label(self) -> str:
        return "fix" if self.kind == "fix" else "write"


@dataclass
class Drill:
    """Read code, then find the bug or say what it does."""

    id: str
    title: str
    concept: str
    code: str
    question: str
    explain: str
    hints: tuple[str, str]
    choices: list[str] = field(default_factory=list)  # multiple choice...
    answer: int = 0  # ...index of the right choice
    answer_lines: set[int] = field(default_factory=set)  # ...or "which line?"
    own_words: bool = False  # ask "in your own words" first
    fixed: str = ""  # corrected code, shown after
    label: str = "read"


@dataclass
class Question:
    prompt: str
    choices: list[str]
    answer: int
    explain: str
    code: str = ""


@dataclass
class Quiz:
    id: str
    title: str
    questions: list[Question]
    concept: str = "review"
    label: str = "quiz"

    @property
    def pass_mark(self) -> int:
        return -(-len(self.questions) * 3 // 5)  # 60%, rounded up


@dataclass
class Unit:
    number: int
    title: str
    intro: str
    steps: list = field(default_factory=list)
