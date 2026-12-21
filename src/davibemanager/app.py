"""Entry point: start the local server, the tray icon and the (small) app window."""

from __future__ import annotations

import argparse
import atexit
import os
import secrets
import shutil
import shlex
import signal
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn

from . import config, omarchy, recentguard
from .engine import Engine
from . import hostenv
from .hostenv import HOST_TYPELIB_DIRS, put_back, set_for_self
from .server.app import Launches, create_app, runtime_dir


PR_SET_DUMPABLE = 4


def no_core_dumps() -> None:
    """A native crash must not write the process's memory to disk: the API key, the conversation,
    a private model's replies opened in memory, the sync group's keys. As every DA app does it (the
    cross-app standard, Nov 2026):

    - not dumpable (`PR_SET_DUMPABLE` 0): the system's collector (systemd-coredump, apport) reads the
      flag, not the limit, and, as a side effect, a debugger or another program of this user's can't
      read the process's memory or its environment;
    - `RLIMIT_CORE`'s soft limit 1, the hard limit left as it is: the kernel aborts the core of a
      process whose limit is exactly 1 ("RLIMIT_CORE is set to 1, aborting core"), even one dumpable
      again, where 0 alone is ignored by systemd-coredump's pipe (measured on MintDev, Nov 14 2026);
      and the programs it starts may raise their own again, as a hard limit of 0 kept them from;
    - `/proc/self/coredump_filter` 0: no memory of it in any core that is still made. Written first: a
      process that isn't dumpable may not write its own (its /proc/self files are root's).

    What it starts runs dumpable again (the flag is reset when a program is started), and the
    sandbox's guard still reads the start time in /proc/<pid>/stat, which stays readable. Linux only;
    failures are ignored: the app runs as before (SealedLore's gui/app.py, Sept 2026)."""
    if not sys.platform.startswith("linux"):
        return
    try:
        # first: once the process isn't dumpable its /proc/self files are root's, and this one can't be written
        with open("/proc/self/coredump_filter", "w") as f:
            f.write("0")
    except OSError:
        pass
    try:
        import resource

        _, hard = resource.getrlimit(resource.RLIMIT_CORE)
        resource.setrlimit(resource.RLIMIT_CORE, (1 if hard == resource.RLIM_INFINITY or hard >= 1 else hard, hard))
    except (ImportError, ValueError, OSError):
        pass
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except (OSError, AttributeError):
        pass


def no_telemetry() -> None:
    """Nothing of the app's own is ever sent to an OpenTelemetry collector, whatever the environment says. FastAPI
    (0.142 on) and mcp (under the builder) trace through OpenTelemetry's API, whose global providers are deferred
    until something sets them, and the environment can set them: OTEL_PYTHON_TRACER_PROVIDER, _METER_PROVIDER and
    _LOGGER_PROVIDER name a provider for the API to load from whatever is installed (a source install may have the
    OTel SDK), and FASTAPI_OTEL_AUTO_CONFIGURE=true has FastAPI add OTLP exporters to OTEL_EXPORTER_OTLP_ENDPOINT, over
    http too (in the AppImage, which has no exporters, it stopped the app's server from starting instead). The
    providers are set here, before anything asks for one, to the API's own no-op ones: they can't be set again,
    by the environment or by a library, for as long as the process runs. FastAPI's own telemetry is off as well
    (server.app.TELEMETRY_OFF). Called first thing in main, with no_core_dumps."""
    from opentelemetry import metrics, trace
    try:
        from opentelemetry import logs                  # OpenTelemetry 1.46 on (opentelemetry._logs is its old name)
    except ImportError:
        from opentelemetry import _logs as logs
    trace.set_tracer_provider(trace.NoOpTracerProvider())
    metrics.set_meter_provider(metrics.NoOpMeterProvider())
    logs.set_logger_provider(logs.NoOpLoggerProvider())


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Desktop:
    """What the page can't do itself inside the app window: the clipboard (WebKitGTK's async
    clipboard API is unreliable, so it goes through GTK on the main thread), hiding the window to
    the tray, and notifications while it is hidden. The page reaches these through the local
    server (/api/desktop/..., token only): pywebview's own JS bridge builds its functions with
    `new Function`, which the page's Content-Security-Policy rightly refuses."""

    def __init__(self, window=None):
        self._window = window
        self.visible = True
        self.tray = None

    @staticmethod
    def _on_main(fn, timeout: float = 5.0):
        from gi.repository import GLib

        result: dict = {}
        done = threading.Event()

        def run():
            try:
                result["value"] = fn()
            finally:
                done.set()
            return False

        GLib.idle_add(run)
        done.wait(timeout)
        return result.get("value")

    def clipboard_get(self) -> str:
        from gi.repository import Gdk, Gtk

        return self._on_main(lambda: Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).wait_for_text()) or ""

    def clipboard_set(self, text: str) -> None:
        from gi.repository import Gdk, Gtk

        def set_text():
            cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            cb.set_text(text, -1)
            cb.store()

        self._on_main(set_text)

    def show(self) -> None:
        if self._window is not None:
            self._window.show()
            self._window.restore()
            self.visible = True

    def hide(self) -> None:
        if self._window is not None and self.tray and self.tray.available:
            self._window.hide()
            self.visible = False

    def notify(self, title: str, body: str) -> None:
        """Only while the window is hidden: with it open, the chat already says so."""
        if not self.visible:
            from .tray import notify
            notify(title, body)

    def tell_of_tray_library(self, told, remember) -> threading.Thread | None:
        """Where there's no tray only because no AppIndicator library is installed, a notification says once what to
        install for one (tray.tell_of_library: `told` says whether it has been, `remember` keeps that it was), from a
        thread of its own (the thread; None where none is due): it asks the session bus and waits on the
        notification service, neither of which the window's start may wait for."""
        if not getattr(self.tray, "library_missing", False):
            return None
        from .tray import tell_of_library
        thread = threading.Thread(target=tell_of_library, args=(told, remember), daemon=True, name="tray-library")
        thread.start()
        return thread


WEBKIT_INSTALL = ("Ubuntu, Mint, Debian: sudo apt install gir1.2-webkit2-4.1 · Fedora: sudo dnf install webkit2gtk4.1 · "
                  "Arch, CachyOS: sudo pacman -S webkit2gtk-4.1")
# the window: tall enough for a build's card (its summary, what was tested, the checklist, screenshots
# and buttons) on most screens, never larger than the screen, and as the user last left it after that
WINDOW_SIZE = (540, 880)
MIN_SIZE = (380, 480)
SCREEN_MARGIN = (40, 100)            # for the panel, the title bar and some desk around it


def window_size(cfg: config.Config, screen: tuple[int, int] | None = None) -> tuple[int, int]:
    """The size to open the window at: as the user left it (Settings' window_width/height), else the
    default, fitted to `screen` (its monitor's geometry: read here when not given)."""
    s = cfg.settings
    width, height = (s.window_width or WINDOW_SIZE[0]), (s.window_height or WINDOW_SIZE[1])
    if screen is None:
        try:
            from gi.repository import Gdk
            display = Gdk.Display.get_default()
            monitor = display.get_primary_monitor() or display.get_monitor(0)
            geometry = monitor.get_geometry()
            screen = (geometry.width, geometry.height)
        except Exception:  # noqa: BLE001 - no display to ask: the size as it is
            screen = None
    if screen:
        width, height = min(width, screen[0] - SCREEN_MARGIN[0]), min(height, screen[1] - SCREEN_MARGIN[1])
    return max(width, MIN_SIZE[0]), max(height, MIN_SIZE[1])


def desktop_id() -> str:
    """The name the window identifies itself by (X11 WM_CLASS, Wayland app_id). Desktops find
    the window's icon by matching it to an installed .desktop file: KWin on Wayland only by
    exact file name. AppImage integrators (AppImageLauncher, Gear Lever, ...) install our
    davibemanager.desktop under a name of their own, so when running from an AppImage, use the name
    of the installed entry that launches this AppImage; otherwise "davibemanager"."""
    appimage = os.environ.get("APPIMAGE")
    if not appimage:
        return "davibemanager"
    target = os.path.realpath(appimage)
    data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    dirs = [data_home] + (os.environ.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share").split(":")
    for base in dict.fromkeys(d for d in dirs if d):
        apps = Path(base) / "applications"
        try:
            entries = sorted(apps.rglob("*.desktop"))
        except OSError:
            continue
        for f in entries:
            try:
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                key, _, value = line.partition("=")
                key, value = key.strip(), value.strip()
                if key == "TryExec" and value:
                    program = value                       # a plain path
                elif key == "Exec" and value:
                    try:
                        program = shlex.split(value)[0]   # a command line, the path maybe quoted
                    except (ValueError, IndexError):
                        continue
                else:
                    continue
                if os.path.realpath(os.path.expanduser(program)) == target:
                    # a desktop-file id: the path under applications/, with "/" as "-"
                    return str(f.relative_to(apps))[:-len(".desktop")].replace("/", "-")
    return "davibemanager"


def window_icon() -> str | None:
    """The icon file for the window itself (X11 shows it; Wayland takes the desktop entry's)."""
    appdir = os.environ.get("APPDIR")
    for path in ([Path(appdir) / "davibemanager.png"] if appdir else []) + [Path(__file__).parent / "web" / "icon.svg"]:
        if not path.is_file():
            continue
        try:
            import gi
            gi.require_version("GdkPixbuf", "2.0")
            from gi.repository import GdkPixbuf
            GdkPixbuf.Pixbuf.new_from_file(str(path))    # GTK would refuse a file it can't load
            return str(path)
        except Exception:  # noqa: BLE001 - no loader for it: try the next, or go without
            continue
    return None


def _bundled_girepository() -> None:
    """Fill gaps in the host's GObject introspection, from copies bundled in the AppImage (outside
    it there are none, and this does nothing). The host's own always win:
    - PyGObject is built against girepository-2.0, which Fedora and Arch ship inside GLib but
      Debian and Ubuntu package separately (libgirepository-2.0-0) and don't always install. If
      the host has none, the bundled copy is loaded under the same soname, so PyGObject's import
      finds it already loaded.
    - GTK's typelibs refer to base ones (xlib, cairo, freetype, ...) that Arch ships separately
      (gobject-introspection-runtime). Only those the host lacks are added to the search path,
      for this process only (child programs get the original, see hostenv)."""
    import ctypes

    fallback = Path(sys.executable).resolve().parents[2] / "lib/girepository-fallback"
    if not fallback.is_dir():
        return
    try:
        ctypes.CDLL("libgirepository-2.0.so.0")
    except OSError:
        ctypes.CDLL(str(fallback / "libgirepository-2.0.so.0"), mode=ctypes.RTLD_GLOBAL)
    missing = [str(d) for d in sorted((fallback / "typelibs").glob("*"))
               if not any(os.path.exists(f"{h}/{d.name}.typelib") for h in HOST_TYPELIB_DIRS)]
    if missing:
        current = os.environ.get("GI_TYPELIB_PATH")
        set_for_self("GI_TYPELIB_PATH", ":".join(missing + ([current] if current else [])))


def harden_window(webview) -> None:
    """The app window's WebKit settings, before it starts: a file:// page may not read other files (pywebview allows
    it by default). Nothing of DA Vibe Manager's is file://: the page is the local server's, and a file dropped on the
    window would otherwise load in it as one (the page cancels such drops too: app.js dropping). Links meant for
    elsewhere still open in the browser. (DA Toolkit's harden_window; until Nov 2026 the window kept pywebview's.)"""
    webview.settings["ALLOW_FILE_URLS"] = False
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True


def own_dialogs() -> None:
    """GTK's own file dialogs in the app window, never the desktop portal's, where the environment asks GTK for
    the portal's (GTK_USE_PORTAL=1, which some KDE desktops set). The app isn't dumpable (no_core_dumps), and
    xdg-desktop-portal refuses every request of a process that isn't ("Portal operation not allowed: Unable to
    open /proc/PID/root", DA Toolkit measured with 1.20.0), so the window's dialogs for attaching a file,
    importing a .vibe or restoring a backup would never open. GTK reads the variable once, at the first dialog:
    set before GTK starts, for this process only (the programs it starts get the value it was: hostenv). The
    window uses the portal for nothing else (DA Toolkit's app.own_dialogs)."""
    if os.environ.get("GTK_USE_PORTAL", "").startswith("1"):
        set_for_self("GTK_USE_PORTAL", "0")


def window_problem() -> str | None:
    """Why the app window can't open here (no WebKitGTK, no display), or None if it can."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "There is no graphical display."
    try:
        _bundled_girepository()
        import gi
        from gi.repository import GLib

        # the window's class and Wayland app_id, which desktops match to our desktop entry (and its
        # icon); GTK takes it from the program name when it starts (importing Gtk, below), so it's
        # set first. Otherwise it would be "__main__.py" (`python -m davibemanager`).
        GLib.set_prgname(desktop_id())
        GLib.set_application_name("DA Vibe Manager")
        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        from gi.repository import Gtk, WebKit2  # noqa: F401
    except Exception as e:  # noqa: BLE001 - a missing typelib, an old GLib, a broken install: all mean "no window"
        return f"The app window needs WebKitGTK 4.1, which isn't installed ({e}). Install it ({WEBKIT_INSTALL})"
    return None


def launch_argv() -> list[str]:
    """How to start this app again (for the autostart and Omarchy menu entries)."""
    appimage = os.environ.get("APPIMAGE")
    if appimage:
        return [appimage]
    return [sys.executable, "-m", "davibemanager"]


def launch_command() -> str:
    return shlex.join(launch_argv())


def browser_opener(port: int, launches: Launches):
    """What opens the default browser on the app: on a one-time code (server.app.Launches), never the token,
    since what a browser is opened with is on its command line, which every user of this computer can read."""
    def open_in_browser() -> None:
        # the browser started with the environment as it was (hostenv.open_url): not this app's GTK_USE_PORTAL=0
        hostenv.open_url(f"http://127.0.0.1:{port}/#c={launches.new()}")
    return open_in_browser


def stop_on_signals(server) -> None:
    """In the browser, the signals that end DA Vibe Manager (Ctrl+C, SIGTERM, a logout's SIGHUP) ask the server to stop,
    as Quit does, so the engine stops the sandbox, Claude Code and the gateway; a second one stops without waiting for open requests. Until Nov 2026 Ctrl+C was a
    KeyboardInterrupt in the main thread's join of the server's thread, which Python 3.12 then takes for ended: the
    process left with that thread killed and none of this done, and SIGTERM and SIGHUP had no handler at all (DA
    Toolkit's stop_on_signals). The app window has its own (on_started)."""
    def stop(signum, frame) -> None:
        if server.should_exit:
            server.force_exit = True
        server.should_exit = True
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)


# how long the app's own server is given to start (its engine's start: the chats listed, the sandbox's start
# begun, sync's tor begun), after which the app ends, saying so, rather than wait for good
STARTUP_SECONDS = 60
# how long the window's start waits for GTK's thread to make the tray (tray_on_gtk_thread)
TRAY_SECONDS = 10.0


def tray_on_gtk_thread(make, limit: float = TRAY_SECONDS, idle_add=None):
    """What `make()` returns (the tray), made on GTK's own thread: None if GTK's thread hasn't made it within `limit`
    seconds (then it isn't made later either), or making it failed. pywebview calls the window's on_started on a thread
    of its own, and the tray (AppIndicator's objects, a Gtk.Menu) was made there, while GTK's thread was still setting
    up the window: GTK isn't thread-safe, and on a desktop with a tray the app crashed as it started, in GTK's theme
    and icon set-up (SIGSEGV in libgtk-3, about one start in six on Omarchy, Nov 2026)."""
    if idle_add is None:
        from gi.repository import GLib
        idle_add = GLib.idle_add
    done, lock, out = threading.Event(), threading.Lock(), {"late": False}

    def run():
        with lock:
            if out["late"]:
                return False                    # given up on: not made now
            try:
                out["tray"] = make()
            except Exception as e:  # noqa: BLE001 - no tray, said as Python says it
                print(f"The tray couldn't be made: {type(e).__name__}: {e}", file=sys.stderr)
            finally:
                done.set()
        return False
    idle_add(run)
    if not done.wait(limit):
        with lock:
            out["late"] = True
            if not done.is_set():
                return None
    return out.get("tray")


def wait_until_started(server, thread: threading.Thread, limit: float = STARTUP_SECONDS) -> None:
    """Wait for the app's own server to have started, `limit` seconds at most: SystemExit, saying why, otherwise.
    Until Nov 2026 this waited for as long as it took, and before the window, with the single-instance name taken:
    a start that hung (on a keyring waiting for its password) left nothing on the screen, and every start after it
    only said the app was running already."""
    deadline = time.monotonic() + limit
    while not server.started:
        if not thread.is_alive():
            raise SystemExit("Server failed to start.")
        if time.monotonic() > deadline:
            raise SystemExit(f"DA Vibe Manager didn't get started within {limit:g} seconds, so it stopped. Start it again; "
                             "if this keeps happening, start it from a terminal to see why.")
        time.sleep(0.05)


def _lingering() -> bool:
    """Whether a thread is still at work that Python would wait for at exit, without a limit: one that isn't a
    daemon, or a worker of an executor (asyncio.to_thread's: Python joins every one of them as it ends, a daemon's
    too, concurrent.futures' own exit handler)."""
    import concurrent.futures.thread as pool

    main = threading.main_thread()
    if any(t.is_alive() and not t.daemon and t is not main for t in threading.enumerate()):
        return True
    return any(t.is_alive() for t in list(getattr(pool, "_threads_queues", {})))


def leave(code=0) -> None:
    """End the app: once its window has closed (or the browser's server stopped), the process ends, whatever is
    still at work. Python would first wait for every thread that isn't a daemon and every executor's worker, each
    for as long as it takes: a backup writing to a share that has gone, an install, an attestation whose service
    stopped answering kept the app (and its single-instance name, so it could not be started again) there for good
    (until Nov 2026). With any of them still at work the exit handlers run, the output is flushed and the process
    ends here; what they were doing was for an app that is no longer there (DA Media Browser's gui/app._leave).
    The single-instance name is given up first: a thread stuck in the kernel on a share that has gone keeps even
    an ending process there for a while (tray.release_single_instance)."""
    if isinstance(code, str):
        print(code, file=sys.stderr)
        code = 1
    code = 0 if code is None else code
    from . import tray as tray_mod
    tray_mod.release_single_instance()
    if not _lingering():
        raise SystemExit(code)
    try:
        atexit._run_exitfuncs()
    finally:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:  # noqa: BLE001 - closed or gone: nothing to flush
                pass
        os._exit(code if isinstance(code, int) else 1)


def run(argv: list[str] | None = None) -> None:
    """The app's entry point (`python -m davibemanager`, the `davibemanager` command): main, then leave."""
    code = 0
    try:
        main(argv)
    except SystemExit as stop:
        code = stop.code
    except KeyboardInterrupt:
        code = 130
    except BaseException:  # noqa: BLE001 - said as Python says it, then the app ends all the same
        import traceback
        traceback.print_exc()
        code = 1
    leave(code)


def server_config(app, port: int) -> uvicorn.Config:
    """The app's own server, on asyncio's loop, never uvloop (which uvicorn would pick when it's
    installed): uvloop's fork handler takes the GIL in a forked child, and GTK's image loader on
    Ubuntu 26.04 (glycin) forks from a thread of its own. A fork that fell while uvloop started a
    process (podman, as the app starts) left that child waiting for the GIL forever, and GTK waiting
    for the child: the window never opened (1 start in 6 there, Nov 2026). Requests still open when it stops are
    given three seconds (timeout_graceful_shutdown): one waiting on the user didn't let Quit end the app."""
    return uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", ws_max_size=16 * 1024 * 1024,
                          loop="asyncio", timeout_graceful_shutdown=3)


def main(argv: list[str] | None = None) -> None:
    no_core_dumps()     # first: nothing the app holds is ever written out by a crash, its arguments' handling included
    no_telemetry()      # and nothing of it is sent to a telemetry collector, whatever the environment says
    hostenv.browsers_get_the_original_environment()       # the window's links too (pywebview's webbrowser.open)
    ap = argparse.ArgumentParser(prog="davibemanager", description="Your Linux helper, in the tray")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--browser", action="store_true",
                      help="open in the default web browser instead of the app window")
    mode.add_argument("--window", action="store_true",
                      help="open the app window even if Settings say to use the browser")
    ap.add_argument("--hidden", action="store_true", help="start in the tray, without showing the window")
    ap.add_argument("--no-open", action="store_true",
                    help="with the browser: only print the URL (for opening it yourself)")
    ap.add_argument("--port", type=int, default=0, help="port to listen on (default: random)")
    args = ap.parse_args(argv)
    if args.window and args.no_open:
        # --no-open prints the address for a browser; until Nov 2026 it won over --window without a word (DA Toolkit's)
        ap.error("--no-open goes with the browser (it prints the address to open): leave out --window")

    from . import tray as tray_mod
    shown = threading.Event()
    desktop_ref: dict = {}

    def show_from_elsewhere():
        d = desktop_ref.get("desktop")
        if d is not None:
            from gi.repository import GLib
            GLib.idle_add(lambda: (d.show(), False)[1])
        elif desktop_ref.get("browser") is not None:
            desktop_ref["browser"]()        # in the browser: a page of its own, for a launch code of its own
        else:
            shown.set()
    if not tray_mod.claim_single_instance(show_from_elsewhere):
        print("DA Vibe Manager is already running; its window was brought up.", file=sys.stderr)
        return

    token = secrets.token_urlsafe(32)
    port = args.port or _free_port()
    config.private_folders()            # settings, data and state: this user's alone, whatever they were
    cfg, broken = config.load_or_set_aside()
    if broken:
        print(broken, file=sys.stderr)
    # a password written into an address: back from the keyring, or moved there out of config.toml; and a key saved
    # before keys were held to their address, given the addresses beside it (config.settle_key_origins), kept so at
    # once: an address edited afterwards can't take it along
    moved = config.take_passwords(cfg)
    if moved or cfg.__dict__.pop("_origins_settled", False):
        try:
            config.save(cfg)
        except OSError:
            pass
    use_browser = args.browser or args.no_open or (cfg.settings.ui_mode == "browser" and not args.window)
    notice = broken
    if not use_browser:
        own_dialogs()                           # before GTK starts
        problem = window_problem()
        if problem:
            put_back("GTK_USE_PORTAL")          # the browser that opens instead uses what the desktop asks
            use_browser, why = True, f"{problem}. Running in your web browser until then."
            notice = f"{notice} {why}".strip()
            print(why, file=sys.stderr)
    desktop = None if use_browser else Desktop()
    desktop_ref["desktop"] = desktop

    runtime = runtime_dir()

    def make_engine(emit):
        engine = Engine(cfg, emit, runtime, notify=desktop.notify if desktop else None)
        engine.ui_notice = notice
        engine.launch_command, engine.launch_argv = launch_command(), launch_argv()
        tray_mod.refresh_autostart(engine.launch_command)
        omarchy.refresh_self_entry(engine.launch_argv, tray_mod.ICON)
        holder["engine"] = engine
        return engine

    holder: dict = {}
    # the window's size as the user leaves it, remembered a moment after they stop resizing (and at quit)
    size: dict = {"w": 0, "h": 0, "timer": None}

    def remember_size():
        engine = holder.get("engine")
        if engine is not None and engine.loop is not None and size["w"] and size["h"]:
            try:
                engine.loop.call_soon_threadsafe(engine.remember_window, size["w"], size["h"])
            except RuntimeError:
                pass                            # the loop has closed: quitting

    def remember_tray_library():
        """That the tray library's notification was shown, saved on the engine's loop as the window's size is: not
        saved (the engine gone, quitting), it is said again at the next start."""
        engine = holder.get("engine")
        if engine is not None and engine.loop is not None:
            try:
                engine.loop.call_soon_threadsafe(engine.remember_tray_library)
            except RuntimeError:
                pass
    launches = Launches()
    app = create_app(token, make_engine, desktop, on_quit=lambda: quit_all(), launches=launches)
    server = uvicorn.Server(server_config(app, port))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        wait_until_started(server, thread, STARTUP_SECONDS)
    except SystemExit:
        server.should_exit = True
        shutil.rmtree(runtime, ignore_errors=True)
        raise

    url = f"http://127.0.0.1:{port}/?t={token}"
    open_in_browser = browser_opener(port, launches)

    def quit_all():
        if size["timer"] is not None:
            size["timer"].cancel()
        remember_size()
        server.should_exit = True
        if desktop is not None and desktop._window is not None:
            from gi.repository import GLib
            GLib.idle_add(lambda: (desktop._window.destroy(), False)[1])

    try:
        if use_browser:
            stop_on_signals(server)
            # for the user's own terminal, to open by hand: the token in the fragment, which a browser never sends, so
            # it is in no request's first line, nor in a proxy's or a history's record of one (until Nov 2026 it was
            # ?t=; DA Toolkit's). The window keeps ?t=: it is given its address in this process, on no command line.
            url = f"http://127.0.0.1:{port}/#t={token}"
            print(f"DA Vibe Manager running. Open this URL (keep it private - it grants access to the app):\n{url}",
                  flush=True)
            if not args.no_open:
                desktop_ref["browser"] = open_in_browser
                open_in_browser()
            while thread.is_alive():  # until Quit in the page, or Ctrl+C
                thread.join(0.5)
        else:
            import webview
            from gi.repository import GLib      # the window's signal handlers (on_started)

            width, height = window_size(cfg)
            window = webview.create_window("DA Vibe Manager", url + "&desktop=1", width=width, height=height,
                                           min_size=MIN_SIZE, hidden=args.hidden, text_select=True,
                                           background_color=config.WINDOW_BACKGROUND.get(cfg.settings.theme, "#111418"))
            desktop._window = window
            desktop.visible = not args.hidden

            def on_resized(width, height):
                size["w"], size["h"] = int(width), int(height)
                if size["timer"] is not None:
                    size["timer"].cancel()
                size["timer"] = threading.Timer(1.0, remember_size)
                size["timer"].daemon = True
                size["timer"].start()
            window.events.resized += on_resized

            def on_closing():
                if desktop.tray and desktop.tray.available and server.started and not server.should_exit:
                    desktop.hide()
                    return False          # keep running in the tray
                server.should_exit = True
                return True
            window.events.closing += on_closing

            def new_chat():
                engine = holder.get("engine")
                if engine is not None and engine.loop is not None:
                    import asyncio
                    fut = asyncio.run_coroutine_threadsafe(engine.new_chat(), engine.loop)
                    # refused (the assistant is busy): the window says why, rather than nothing happening
                    fut.add_done_callback(lambda f: not f.cancelled() and f.exception() is not None
                                          and engine.emit("toast", level="error", text=str(f.exception())))
                desktop.show()

            def on_started():
                # (pywebview calls this on a thread of its own: the tray is made on GTK's, tray_on_gtk_thread)
                desktop.tray = tray_on_gtk_thread(
                    lambda: tray_mod.Tray(on_open=desktop.show, on_new_chat=new_chat, on_quit=quit_all))
                if not (desktop.tray and desktop.tray.available):
                    desktop.show()            # no tray to come back from: never start hidden
                    desktop.tell_of_tray_library(lambda: cfg.settings.told_tray_library, remember_tray_library)
                if shown.is_set():
                    desktop.show()

                def close(*_):
                    quit_all()
                    return False

                for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, close)

            harden_window(webview)
            # the page's file choosers (attaching files, importing a .vibe, restoring a backup) keep
            # their files out of the desktop's recent files list (recentguard)
            recentguard.guard_pywebview(window)
            webview.start(on_started, gui="gtk", private_mode=True, icon=window_icon())
    except KeyboardInterrupt:
        pass
    finally:
        recentguard.put_back()          # GTK writes the list from its model as the loop ends
        server.should_exit = True
        # the engine stops the sandbox first (well under a second), then Claude Code and the gateway
        thread.join(timeout=20)
        shutil.rmtree(runtime, ignore_errors=True)


if __name__ == "__main__":
    main()
