"""Subprocess wrapper with timeouts, tool detection and dry-run support."""
from __future__ import annotations

import shlex
import shutil
import subprocess
import time
from typing import List, Union


class CmdResult:
    def __init__(self, cmd: str, code: int, out: str, duration: float, timed_out: bool = False):
        self.cmd = cmd
        self.code = code
        self.out = out                 # merged stdout + stderr
        self.duration = duration
        self.timed_out = timed_out

    @property
    def ok(self) -> bool:
        return self.code == 0 and not self.timed_out


class Runner:
    """Runs external tools safely (argument lists, never a shell)."""

    def __init__(self, default_timeout: int = 300, dry_run: bool = False):
        self.default_timeout = default_timeout
        self.dry_run = dry_run
        self._which_cache: dict = {}

    def which(self, tool: str) -> bool:
        if tool not in self._which_cache:
            self._which_cache[tool] = shutil.which(tool) is not None
        return self._which_cache[tool]

    def run(self, cmd: Union[List[str], str], timeout: int = None) -> CmdResult:
        args = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
        pretty = " ".join(shlex.quote(a) for a in args)
        timeout = timeout or self.default_timeout

        if self.dry_run:
            return CmdResult(pretty, 0, f"[dry-run] would execute: {pretty}", 0.0)

        start = time.time()
        try:
            proc = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                text=True,
                errors="replace",
            )
            return CmdResult(pretty, proc.returncode, proc.stdout or "", time.time() - start)
        except subprocess.TimeoutExpired as e:
            partial = e.output or ""
            if isinstance(partial, bytes):
                partial = partial.decode("utf-8", "replace")
            return CmdResult(pretty, 124, partial + f"\n[timed out after {timeout}s]",
                             time.time() - start, timed_out=True)
        except FileNotFoundError:
            return CmdResult(pretty, 127, f"[tool not found: {args[0]}]", 0.0)
        except Exception as e:  # pragma: no cover - defensive
            return CmdResult(pretty, 1, f"[execution error: {e}]", time.time() - start)


class Context:
    """Shared state handed to every module instance."""

    def __init__(self, config: dict, runner: Runner, board):
        self.config = config
        self.runner = runner
        self.board = board
        self.notes: List[dict] = []   # coverage / "not tested" tracking

    def add_note(self, service, reason: str):
        self.notes.append({"target": service.key, "module": reason.split(":")[0],
                           "reason": reason})
