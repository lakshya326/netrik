"""Real-time status board.

Shows every (module -> target) task and its live state so the operator can see
what is queued / running / completed and never wonders whether the run is stuck.
Uses `rich` for a live table when available, and degrades to periodic plain-text
lines otherwise.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Dict, List

try:
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    _RICH = True
except ImportError:  # pragma: no cover
    _RICH = False


STATE_STYLE = {
    "queued": ("QUEUED", "dim"),
    "running": ("RUNNING", "bold yellow"),
    "done": ("DONE", "green"),
    "findings": ("DONE", "bold green"),
    "error": ("ERROR", "bold red"),
    "skipped": ("SKIPPED", "dim cyan"),
}


class Task:
    __slots__ = ("tid", "module", "target", "state", "findings", "start", "end", "detail")

    def __init__(self, tid, module, target):
        self.tid = tid
        self.module = module
        self.target = target
        self.state = "queued"
        self.findings = 0
        self.start = None
        self.end = None
        self.detail = ""


class StatusBoard:
    def __init__(self, use_rich: bool = True, max_visible: int = 25):
        self.tasks: Dict[str, Task] = {}
        self.order: List[str] = []
        self.log_lines: deque = deque(maxlen=12)
        self.lock = threading.Lock()
        self.use_rich = use_rich and _RICH
        self.max_visible = max_visible
        self.console = Console() if _RICH else None
        self._t0 = time.time()

    # -- task lifecycle ----------------------------------------------------- #
    def register(self, tid, module, target):
        with self.lock:
            if tid not in self.tasks:
                self.tasks[tid] = Task(tid, module, target)
                self.order.append(tid)

    def start(self, tid):
        with self.lock:
            t = self.tasks.get(tid)
            if t:
                t.state = "running"
                t.start = time.time()

    def finish(self, tid, findings=0, error=None, skipped=False):
        with self.lock:
            t = self.tasks.get(tid)
            if not t:
                return
            t.end = time.time()
            t.findings = findings
            if error:
                t.state = "error"
                t.detail = error[:60]
            elif skipped:
                t.state = "skipped"
            else:
                t.state = "findings" if findings else "done"

    def log(self, msg: str):
        with self.lock:
            self.log_lines.append(f"{time.strftime('%H:%M:%S')}  {msg}")

    # -- counters ----------------------------------------------------------- #
    def _counts(self):
        c = {"queued": 0, "running": 0, "done": 0, "error": 0, "skipped": 0, "findings": 0}
        for t in self.tasks.values():
            c[t.state] = c.get(t.state, 0) + 1
        return c

    # -- rendering ---------------------------------------------------------- #
    def render(self):
        with self.lock:
            c = self._counts()
            total = len(self.tasks)
            completed = c["done"] + c["error"] + c["skipped"] + c["findings"]
            elapsed = int(time.time() - self._t0)

            header = Text()
            header.append(f" Elapsed {elapsed//60:02d}:{elapsed%60:02d}   ", style="bold")
            header.append(f"Total {total}  ", style="white")
            header.append(f"Running {c['running']}  ", style="bold yellow")
            header.append(f"Queued {c['queued']}  ", style="dim")
            header.append(f"Done {c['done']+c['findings']}  ", style="green")
            header.append(f"Findings {sum(t.findings for t in self.tasks.values())}  ",
                          style="bold green")
            header.append(f"Errors {c['error']}", style="red")

            table = Table(expand=True, show_edge=False, pad_edge=False)
            table.add_column("Module", style="cyan", no_wrap=True, width=10)
            table.add_column("Target", no_wrap=True, width=22)
            table.add_column("Status", no_wrap=True, width=9)
            table.add_column("Find", justify="right", width=4)
            table.add_column("Time", justify="right", width=6)
            table.add_column("Note", overflow="ellipsis")

            # Show running first, then queued, then most-recent completed.
            running = [t for t in self.tasks.values() if t.state == "running"]
            queued = [t for t in self.tasks.values() if t.state == "queued"]
            finished = [t for t in self.tasks.values()
                        if t.state in ("done", "findings", "error", "skipped")]
            visible = (running + queued[:5] + finished[-self.max_visible:])[: self.max_visible + 6]

            for t in visible:
                label, style = STATE_STYLE.get(t.state, (t.state.upper(), "white"))
                if t.start:
                    dur = (t.end or time.time()) - t.start
                    tstr = f"{dur:4.0f}s"
                else:
                    tstr = "-"
                find = str(t.findings) if t.findings else ("-" if t.state != "running" else "")
                table.add_row(t.module, t.target, Text(label, style=style), find, tstr, t.detail)

            log_panel = Panel(Text("\n".join(self.log_lines) or "starting...",
                                   style="dim"),
                              title="activity log", height=8, border_style="dim")
            return Group(Panel(header, border_style="blue"), table, log_panel)

    # -- plain-text fallback ------------------------------------------------ #
    def print_plain(self):
        with self.lock:
            c = self._counts()
            total = len(self.tasks)
            running = [t for t in self.tasks.values() if t.state == "running"]
            done = c["done"] + c["findings"] + c["error"] + c["skipped"]
            line = (f"[{time.strftime('%H:%M:%S')}] progress {done}/{total} | "
                    f"running={c['running']} queued={c['queued']} "
                    f"findings={sum(t.findings for t in self.tasks.values())} "
                    f"errors={c['error']}")
            print(line, flush=True)
            for t in running[:6]:
                print(f"    -> {t.module:<10} {t.target}", flush=True)
