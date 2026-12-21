"""Nothing the app waits on waits without a limit (the never-freeze rule, Nov 2026): a program killed at its time
isn't then waited for for good, and what can wait is never asked on the event loop or the window's thread
without a short limit. The keyring's own limit is tested in tests/test_creds.py."""

import ast
import asyncio
import subprocess
import sys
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


# --- the app's start and its end -------------------------------------------------------------------------------

def test_quitting_ends_the_app_whatever_is_still_at_work():
    """Python waits at exit for every thread that isn't a daemon and every executor's worker (asyncio.to_thread's),
    without a limit: a backup writing to a share that has gone kept the app, and its single-instance name, there for
    good. The exit handlers still run."""
    import textwrap

    code = textwrap.dedent("""
        import atexit, threading
        from concurrent.futures import ThreadPoolExecutor
        from davibemanager import app
        stuck = threading.Event()
        atexit.register(lambda: print("exit handlers ran", flush=True))

        def main(argv=None):
            threading.Thread(target=stuck.wait).start()                  # not a daemon
            pool = ThreadPoolExecutor(1)
            threading.Thread(target=lambda: pool.submit(stuck.wait), daemon=True).start()
            pool.submit(stuck.wait)                                      # an executor's worker, stuck for good
            raise SystemExit(3)
        app.main = main
        app.run()
    """)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert out.returncode == 3 and "exit handlers ran" in out.stdout, out.stderr


@pytest.mark.parametrize("how", ["SIGTERM", "SIGINT", "Quit"])
def test_with_the_gateway_serving_the_app_still_ends_promptly_on_a_signal_or_quit(tmp_path, how):
    """The gateway serves the sandbox's model requests with a uvicorn server of its own, besides the app's. uvicorn
    takes SIGINT and SIGTERM from whoever had them while it serves, if it serves on the main thread; the line that
    was to stop it (install_signal_handlers) had done nothing since uvicorn 0.29. It serves on the engine's loop,
    the app's server's thread, so the signals stay the app's (stop_on_signals, in the browser): the real app, with
    the gateway started as a sandbox's start starts it and answering on its socket, ends within seconds of either
    signal, or of Quit, and its exit handlers run."""
    import os
    import signal
    import socket

    from helpers import AppProcess

    prelude = """
        import atexit, signal, threading
        from davibemanager import engine as engine_mod
        from davibemanager.gateway import Gateway
        atexit.register(lambda: print("exit handlers ran", flush=True))
        real_start = engine_mod.Engine.start

        async def start(self):
            await real_start(self)
            self.gateway = Gateway(self._gateway_dir(), self._builder_upstream)     # as _start_container makes it
            await self.gateway.start()
            print("gateway", self.gateway._uvicorn.started, self.gateway.model_socket,
                  threading.current_thread() is threading.main_thread(), flush=True)

            def handler():                      # SIGTERM's, once the app has set its own (after its server started)
                while signal.getsignal(signal.SIGTERM) in (signal.SIG_DFL, None):
                    threading.Event().wait(0.05)
                print("handler", getattr(signal.getsignal(signal.SIGTERM), "__qualname__", "?"), flush=True)
            threading.Thread(target=handler, daemon=True).start()
        engine_mod.Engine.start = start
    """
    running = AppProcess(tmp_path, prelude=prelude)
    try:
        _, started, sock, on_main = running.wait_for_line("gateway ", 20).split()
        assert started == "True" and on_main == "False"
        assert running.wait_for_line("handler ", 10) == "handler stop_on_signals.<locals>.stop"
        with socket.socket(socket.AF_UNIX) as s:                         # its server answers
            s.settimeout(5)
            s.connect(sock)
            s.sendall(b"GET /v1/models HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n")
            assert s.recv(16).startswith(b"HTTP/1.1 ")
        if how == "Quit":
            assert running.post("/api/quit").status_code == 200
        else:
            os.kill(running.proc.pid, getattr(signal, how))
        took = running.ended_within(15)
        assert took is not None and took < 8, f"{how}: still running; it printed:\n" + "\n".join(running.lines)
        assert running.proc.returncode == 0 and "exit handlers ran" in running.lines
        assert not os.path.exists(sock)                                   # the gateway stopped with it
    finally:
        running.close()


def test_a_start_that_doesnt_finish_ends_the_app_saying_so(monkeypatch, tmp_path):
    """app.main waited for its server to start for as long as it took, before the window, with the single-instance
    name taken: every start after a hung one only said the app was running already."""
    import uvicorn

    from davibemanager import app, tray

    never = threading.Event()

    class Server:                      # its start never ends
        def __init__(self, config):
            self.started, self.should_exit = False, False

        def run(self):
            never.wait(30)
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    (tmp_path / "xdg_runtime_dir").mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(tray, "claim_single_instance", lambda on_show: True)
    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr(app, "STARTUP_SECONDS", 0.5, raising=False)
    try:
        ended, value = _within(5, app.main, ["--no-open"])
        assert ended and isinstance(value, SystemExit) and "didn't get started" in str(value.code)
    finally:
        never.set()


def test_omarchys_caches_are_made_again_without_the_start_waiting(monkeypatch, tmp_path):
    """refresh_caches ran gtk-update-icon-cache and update-desktop-database, a minute each at most, on the event loop
    as the app started, before the window could load."""
    gate = threading.Event()
    ran = []

    def slow(argv, **kw):
        ran.append(argv[0])
        gate.wait(10)
    monkeypatch.setattr(procs, "run", slow)
    monkeypatch.setattr(omarchy.shutil, "which", lambda name: "/bin/true")
    monkeypatch.setattr(omarchy, "icon_theme_dir", lambda: tmp_path)
    monkeypatch.setattr(omarchy, "applications_dir", lambda: tmp_path)
    try:
        started = time.monotonic()
        omarchy.refresh_caches()
        assert time.monotonic() - started < 0.5
        deadline = time.monotonic() + 3
        while not ran and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ran == ["gtk-update-icon-cache"]             # running, and nobody waits for it
    finally:
        gate.set()


# --- the window's state asks nothing that can wait ---------------------------------------------------------------

async def test_the_windows_state_doesnt_ask_flatpak(env, monkeypatch, tmp_path):
    """Every redraw (each change, each WebSocket connect, /api/state) asked `flatpak info` whether Gear Lever was
    there, on the event loop, 20 seconds at most each time, with nothing kept."""
    engine, _, events = env
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "bin" / "flatpak").write_text("")
    gate, asked = threading.Event(), []

    def slow(argv, **kw):
        asked.append(argv[1:2])
        gate.wait(10)
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(procs, "run", slow)
    try:
        started = time.monotonic()
        for _ in range(3):
            homes = engine.snapshot()["app_homes"]
        assert time.monotonic() - started < 0.5
        assert homes["flatpak"] and not homes["gearlever"]           # not known yet: not there
        assert asked == [["info"]]                                   # asked once, in the background
    finally:
        gate.set()
    deadline = time.monotonic() + 3
    while not engine.snapshot()["app_homes"]["gearlever"] and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    assert engine.snapshot()["app_homes"]["gearlever"]
    for _ in range(50):
        if any(e["type"] == "state" for e in events):
            break
        await asyncio.sleep(0.02)
    assert any(e["type"] == "state" for e in events)                 # the window told once it was found


def test_the_tray_is_made_on_gtks_own_thread_not_the_one_that_asks():
    """pywebview calls on_started on a thread of its own, and the tray (AppIndicator's objects, a Gtk.Menu) was made
    there while GTK's thread set the window up: on Omarchy the app crashed as it started (SIGSEGV in GTK's theme set-up,
    seen under gdb, Nov 2026). It is made on GTK's thread, the caller waiting for it TRAY_SECONDS at most."""
    import queue

    from davibemanager import app
    gtk_jobs: queue.Queue = queue.Queue()
    made_on = []

    def gtk_main():
        while (job := gtk_jobs.get()) is not None:
            job()
    gtk = threading.Thread(target=gtk_main, daemon=True)
    gtk.start()
    try:
        tray = app.tray_on_gtk_thread(lambda: made_on.append(threading.current_thread()) or "tray", 5, gtk_jobs.put)
        assert tray == "tray" and made_on == [gtk]
    finally:
        gtk_jobs.put(None)


def test_a_tray_gtk_doesnt_make_in_time_isnt_waited_for_nor_made_later():
    from davibemanager import app
    later = []
    made = []
    started = time.monotonic()
    assert app.tray_on_gtk_thread(lambda: made.append(1) or "tray", 0.2, later.append) is None
    assert time.monotonic() - started < 2
    later[0]()                                  # GTK's thread gets to it after all
    assert made == []


async def test_a_look_asks_the_shares_server_not_only_the_clients_cache(tmp_path, monkeypatch):
    """Right after an NFS or SMB share has gone, lstat and scandir are answered from the client's cache: a look that
    only asked those said the folder was there, and Open started an app (Open the folder, a file manager) that then
    hung on it (Fedora 44, Nov 2026). statvfs always goes to the server: a look asks it first, of each path."""
    from davibemanager import folders
    real = sys.executable
    wrapper = tmp_path / "python-whose-statvfs-hangs"
    # the share's server not answering: statvfs waits, while stat (the client's cache) answers at once
    wrapper.write_text("#!/bin/sh\n"
                       "while [ \"$1\" != \"-c\" ]; do shift; done; shift\n"
                       f"exec {real} -I -S -c 'import os, sys, time\n"
                       "os.statvfs = lambda p: time.sleep(30)\n"
                       "src = sys.argv[1]; sys.argv = sys.argv[1:]\n"
                       "exec(compile(src, \"look\", \"exec\"))' \"$@\"\n")
    wrapper.chmod(0o755)
    folder = tmp_path / "on-the-share"
    folder.mkdir()
    monkeypatch.setattr(folders, "SHARE_SECONDS", 1.0)
    assert await folders.kind(str(folder)) == "folder"          # the real Python: there
    monkeypatch.setattr(sys, "executable", str(wrapper))
    started = time.monotonic()
    with pytest.raises(folders.Stalled):
        await folders.kind(str(folder))
    with pytest.raises(folders.Stalled):
        await folders.kind(str(folder / "not-there-yet"))       # the nearest folder that is: asked of it
    assert time.monotonic() - started < 10
