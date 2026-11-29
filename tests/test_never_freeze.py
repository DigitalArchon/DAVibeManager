"""Nothing the app waits on waits without a limit (the never-freeze rule, Nov 2026): a program killed at its time
isn't then waited for for good, and what can wait is never asked on the event loop or the window's thread
without a short limit. The keyring's own limit is tested in tests/test_creds.py."""

import ast
import asyncio
import subprocess
import threading
import time
from pathlib import Path

import pytest

from davibemanager import integrate, omarchy, procs, sysinfo
from davibemanager.workspace import podman

SRC = Path(__file__).resolve().parents[1] / "src" / "davibemanager"


class Stuck:
    """A program stuck in the kernel (on a share that has gone): it never ends, killed or not, until `go` is set."""
    go = threading.Event()
    killed = 0

    def __init__(self, *args, **kwargs):
        self.args, self.returncode, self.pid = args, None, 999999
        self.stdin = self.stdout = self.stderr = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.wait()

    def communicate(self, input=None, timeout=None):
        if timeout is not None:
            Stuck.go.wait(timeout)
            if not Stuck.go.is_set():
                raise subprocess.TimeoutExpired(self.args, timeout)
        Stuck.go.wait()
        return "", ""

    def kill(self):
        Stuck.killed += 1

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        Stuck.go.wait(timeout)
        if not Stuck.go.is_set():
            raise subprocess.TimeoutExpired(self.args, timeout)
        return 0


@pytest.fixture
def stuck(monkeypatch):
    Stuck.go = threading.Event()
    Stuck.killed = 0
    monkeypatch.setattr(subprocess, "Popen", Stuck)
    yield Stuck
    Stuck.go.set()


def _within(seconds: float, fn, *args):
    """fn(*args) on a thread of its own: (whether it ended within `seconds`, what it returned or raised)."""
    out: dict = {}

    def go():
        try:
            out["value"] = fn(*args)
        except BaseException as e:  # noqa: BLE001 - looked at by the test
            out["value"] = e
    worker = threading.Thread(target=go, daemon=True)
    worker.start()
    worker.join(seconds)
    return not worker.is_alive(), out.get("value")


@pytest.mark.parametrize("call", [
    lambda: integrate._run(["sh", "-c", "true"], timeout=0.2),
    lambda: sysinfo._run(["sh", "-c", "true"], timeout=0.2),
    lambda: omarchy._version("/nonexistent"),
])
def test_a_program_killed_at_its_time_isnt_then_waited_for(stuck, monkeypatch, call):
    """subprocess.run's timeout kills the program, then waits for it with no limit: one stuck in the kernel kept the
    app's call (Gear Lever's, lspci's, Omarchy's) waiting for good."""
    monkeypatch.setattr(procs, "END_SECONDS", 0.2)
    monkeypatch.setattr(omarchy.shutil, "which", lambda name: "/bin/true")
    ended, _ = _within(5 + 1, call)
    assert ended and stuck.killed == 1


def test_gear_levers_flatpak_asked_with_a_limit_that_holds(stuck, monkeypatch, tmp_path):
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "bin" / "flatpak").write_text("")
    monkeypatch.setattr(procs, "END_SECONDS", 0.2)
    real = procs.run
    monkeypatch.setattr(procs, "run", lambda *a, **k: real(*a, **{**k, "timeout": 0.2}))
    ended, value = _within(3, integrate.GearLever.command)
    assert ended and value is None


def test_no_program_is_waited_for_by_subprocess_run():
    """Every program the app waits for goes through procs.run, whose kill isn't followed by a wait for good."""
    found = []
    for path in SRC.rglob("*.py"):
        if path.name == "procs.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess" \
                    and node.func.attr in ("run", "call", "check_call", "check_output"):
                found.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert found == []


async def test_a_podman_killed_at_its_time_isnt_then_waited_for(monkeypatch):
    """podman.run killed a command that ran out of time, then waited for it with no limit: a podman stuck in the
    kernel (its storage on a share that has gone) kept the sandbox's start, or a build, waiting for good."""
    pids = []
    monkeypatch.setattr(asyncio.subprocess.Process, "kill", lambda self: pids.append(self.pid))   # it doesn't go
    monkeypatch.setattr(procs, "END_SECONDS", 0.3)
    started = time.monotonic()
    try:
        with pytest.raises(asyncio.TimeoutError):
            await podman.run(["sleep", "5"], timeout=0.3)
        assert time.monotonic() - started < 2.5 and pids
    finally:
        import os
        import signal
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


async def test_a_tor_that_doesnt_go_when_killed_isnt_waited_for(monkeypatch, tmp_path):
    from davibemanager.sync import tor as tor_mod

    class Proc:
        returncode = None
        pid = 999999

        def kill(self):
            pass

        async def wait(self):
            await asyncio.Event().wait()            # never
    monkeypatch.setattr(procs, "END_SECONDS", 0.2)
    real_wait_for = asyncio.wait_for

    async def quick(aw, timeout):
        return await real_wait_for(aw, min(timeout, 0.2))
    monkeypatch.setattr(tor_mod.asyncio, "wait_for", quick)
    t = tor_mod.Tor(tor_mod.TorPaths(tmp_path, tmp_path, tmp_path / "torrc", tmp_path / "defaults"))
    t._proc = Proc()
    started = time.monotonic()
    await real_wait_for(t._kill(), 3)          # (until Nov 2026: for good)
    assert time.monotonic() - started < 1.5
