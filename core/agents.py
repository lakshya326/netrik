"""Process-based agent pool for parallel scanning (`--agents N`).

Each *agent* is a separate OS process with its own module registry and tool
runner. Benefits over the default thread pool:
  * Isolation — a segfaulting/hanging external tool or a crash in one agent
    cannot take down the others.
  * True parallelism for result parsing (no GIL contention across agents).

Workers cannot touch the live status board directly, so status/log events flow
back to the main process over a queue that drives the board. Jobs are passed as
picklable specs `(tid, module_name, service)` — never closures.
"""
from __future__ import annotations

import multiprocessing as mp
import sys
import threading
import time
from typing import List, Tuple

# Per-worker globals (initialised once per process in _init).
_CTX = None
_REG = None
_Q = None


class _BoardShim:
    """Stand-in for StatusBoard inside a worker; forwards .log() to the queue.

    Modules only ever call board.log(); any other attribute access returns a
    harmless no-op so a module can never crash an agent by touching the board.
    """

    def __init__(self, q):
        self._q = q

    def log(self, msg):
        try:
            self._q.put(("log", str(msg)), block=False)
        except Exception:
            pass

    def __getattr__(self, _name):
        return lambda *a, **k: None


def _init(config, q, home):
    """Worker initializer: build the registry + runner once per process."""
    global _CTX, _REG, _Q
    if home and home not in sys.path:
        sys.path.insert(0, home)
    from core.registry import Registry
    from core.runner import Context, Runner
    _Q = q
    runner = Runner(default_timeout=config.get("cmd_timeout", 300),
                    dry_run=config.get("_dry_run", False))
    _CTX = Context(config, runner, _BoardShim(q))
    _REG = Registry(_CTX)


def _run_job(spec):
    """Run one (tid, module_name, service) spec. Returns (tid, findings, notes)."""
    tid, module_name, service = spec
    inst = _REG.instances.get(module_name) or _REG.network_modules.get(module_name)
    n_before = len(_CTX.notes)
    try:
        _Q.put(("start", tid), block=False)
    except Exception:
        pass
    if inst is None:
        _Q.put(("finish", tid, 0, "module not found"))
        return (tid, [], [])
    try:
        fs = inst.run(service) or []
        _Q.put(("finish", tid, len(fs), None))
    except Exception as e:                      # agent isolation: never propagate
        _Q.put(("finish", tid, 0, str(e)[:80]))
        fs = []
    notes = list(_CTX.notes[n_before:])
    return (tid, fs, notes)


def run_with_agents(specs: List[Tuple], config: dict, board, n_agents: int,
                    use_live: bool, home: str, dry_run: bool = False):
    """Run specs across N worker processes. `board` must already have every tid
    registered. Returns (findings, notes)."""
    if not specs:
        return [], []
    config = dict(config)
    config["_dry_run"] = dry_run
    n_agents = max(1, min(n_agents, len(specs)))

    ctx_mp = mp.get_context("spawn")
    manager = ctx_mp.Manager()
    q = manager.Queue()

    findings: list = []
    notes: list = []
    drain_done = threading.Event()
    collect_done = threading.Event()

    # Drain status events from the agents onto the board.
    def drain():
        while not drain_done.is_set() or not q.empty():
            try:
                evt = q.get(timeout=0.2)
            except Exception:
                continue
            k = evt[0]
            if k == "start":
                board.start(evt[1])
            elif k == "finish":
                board.finish(evt[1], findings=evt[2], error=evt[3])
            elif k == "log":
                board.log(evt[1])

    drainer = threading.Thread(target=drain, daemon=True)
    drainer.start()

    pool = ctx_mp.Pool(n_agents, initializer=_init, initargs=(config, q, home))

    def collect():
        try:
            for tid, fs, ns in pool.imap_unordered(_run_job, specs, chunksize=1):
                findings.extend(fs)
                notes.extend(ns)
        finally:
            collect_done.set()

    collector = threading.Thread(target=collect, daemon=True)
    collector.start()

    _render_loop(board, collect_done, use_live)

    collector.join()
    pool.close()
    pool.join()
    drain_done.set()
    drainer.join(timeout=2)
    try:
        manager.shutdown()
    except Exception:
        pass
    return findings, notes


def _render_loop(board, done_event, use_live):
    if use_live:
        from rich.live import Live
        with Live(board.render(), refresh_per_second=4, transient=False) as live:
            while not done_event.is_set():
                live.update(board.render())
                time.sleep(0.25)
            live.update(board.render())
    else:
        last = 0.0
        while not done_event.is_set():
            if time.time() - last >= 3:
                board.print_plain()
                last = time.time()
            time.sleep(0.5)
        board.print_plain()
