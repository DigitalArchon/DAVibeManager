"""The system tray icon, and making sure only one copy of the app runs.

The icon is an XApp StatusIcon where the desktop has XApp (Cinnamon, MATE, Xfce on Mint: a left
click opens the window), otherwise an Ayatana AppIndicator (a menu, as on GNOME with the
AppIndicator extension, KDE and most others), or the original AppIndicator with the same API (Arch
packages both; CachyOS installs neither). An AppIndicator counts only where something shows one (a
StatusNotifierWatcher on the session bus: not stock GNOME, without the AppIndicator extension), or
closing the window would hide it to an icon no one can see. With none, there is no tray and closing
the window quits the app, as any other app.

Where there is no tray only because neither AppIndicator library is installed, on a desktop that
would show one (KDE, Omarchy's quickshell, GNOME with the AppIndicator extension), a notification
says so once, with what to install (tell_of_library): on CachyOS's KDE the app had no icon and said
nothing of why (DA Private Coder's, Nov 2026). Where nothing would show one, the library wouldn't
help, and nothing is said.

A second launch (from the menu, or autostart) finds the first through an abstract Unix socket
named for this user and asks it to show its window, then exits. Anyone on this computer can take an
abstract name, so each side asks the other's user (SO_PEERCRED): a launch hands over only to a copy
of this user's, and a copy shows its window only for this user's launches. A name another user took
makes no copy of this one's exit: it runs, unfound by later launches.
"""

from __future__ import annotations

import os
import queue
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable

ICON = Path(__file__).parent / "web" / "icon.svg"
# the AppIndicator libraries' GObject introspection namespaces (version 0.1), in the order they are tried:
# Ayatana's, then the original's, which has the same API
INDICATORS = ("AyatanaAppIndicator3", "AppIndicator3")
# what to install for one: Ayatana's typelib, which brings the library with it, from each distribution's own
# archive (DA Private Coder's, each checked there in Nov 2026: Arch's extra, Fedora 44, Ubuntu 26.04 and 24.04
# (Mint 22), Debian 12 and 13, openSUSE Tumbleweed, Leap 15.6 and 16.0)
INDICATOR_INSTALL = {
    "arch": "sudo pacman -S libayatana-appindicator",
    "fedora": "sudo dnf install libayatana-appindicator-gtk3",
    "debian": "sudo apt install gir1.2-ayatanaappindicator3-0.1",
    "opensuse": "sudo zypper install typelib-1_0-AyatanaAppIndicator3-0_1",
}
# how long gdbus is given to hand that notification to the desktop's notification service, before it is ended
NOTIFY_SECONDS = 10


def _socket_name() -> bytes:
    return f"\0davibemanager-{os.getuid()}".encode()


def peer_uid(sock: socket.socket) -> int | None:
    """The user of the process at the other end of a Unix socket (SO_PEERCRED), or None."""
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    except OSError:
        return None
    return struct.unpack("3i", creds)[1]


def claim_single_instance(on_show: Callable[[], None]) -> bool:
    """True if this is the only copy (it then listens for later launches); False if another copy
    is running, which has been asked to show its window."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(_socket_name())
    except OSError:
        srv.close()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.settimeout(2)
                c.connect(_socket_name())
                if peer_uid(c) != os.getuid():
                    # another user holds this user's name (anyone may take an abstract one): no copy of ours
                    print("Another user's program holds DA Vibe Manager's name for this user; starting anyway.",
                          file=sys.stderr)
                    return True
                c.sendall(b"show\n")
            return False
        except OSError:
            return True          # a stale name nobody answers on: carry on (we just won't be found)
    srv.listen(4)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                if peer_uid(conn) != os.getuid():
                    continue                # only this user's own launches bring the window up
                conn.settimeout(2)
                try:
                    data = conn.recv(64)
                except OSError:
                    continue
                if data.startswith(b"show"):
                    on_show()
    global _claimed
    _claimed = (srv, threading.Thread(target=serve, daemon=True, name="single-instance"))
    _claimed[1].start()
    return True


# this copy's name, and the thread that answers on it, while it holds it (claim_single_instance)
_claimed: tuple[socket.socket, threading.Thread] | None = None


def release_single_instance() -> None:
    """This copy's name given up as it ends (app.leave), so a launch from then on starts a copy of its own. A thread
    let go on a share that has gone (folders.on_a_thread) can keep the process from ending, and every socket it has
    open, until the kernel lets the thread go: half a minute after a desktop's gvfs share went (Fedora 44, Nov 2026),
    when its daemon gave up. A launch meanwhile was told the app was running and its window brought up, with no
    window to bring up. A close alone frees nothing while the thread waits in accept: shutdown wakes it first."""
    global _claimed
    claimed, _claimed = _claimed, None
    if claimed is None:
        return
    srv, thread = claimed
    try:
        srv.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    srv.close()
    thread.join(1)


def _tray_host() -> bool:
    """Whether something on the desktop shows AppIndicators (a StatusNotifierWatcher on the session bus)."""
    from gi.repository import Gio, GLib
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    reply = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                          GLib.Variant("(s)", ("org.kde.StatusNotifierWatcher",)), GLib.VariantType("(b)"),
                          Gio.DBusCallFlags.NONE, 1000, None)
    return bool(reply.unpack()[0])


class Tray:
    """A tray icon with Open / New chat / Quit. All callbacks run on the GTK main thread."""

    def __init__(self, *, on_open: Callable[[], None], on_new_chat: Callable[[], None], on_quit: Callable[[], None]):
        self.on_open, self.on_new_chat, self.on_quit = on_open, on_new_chat, on_quit
        self.kind = ""
        self._icon = None
        self._missing: set[str] = set()      # the AppIndicator namespaces that aren't installed here
        for make in (self._xapp, self._ayatana, self._appindicator):
            try:
                if make():
                    break
            except Exception:  # noqa: BLE001 - this kind isn't available here: try the next
                continue

    @property
    def available(self) -> bool:
        return bool(self.kind)

    @property
    def library_missing(self) -> bool:
        """Whether there's no tray because neither AppIndicator library is installed (not because nothing on the
        desktop would show one)."""
        return not self.available and self._missing >= set(INDICATORS)

    def _menu(self):
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
        menu = Gtk.Menu()
        for label, fn in (("Open DA Vibe Manager", self.on_open), ("New chat", self.on_new_chat), (None, None),
                          ("Quit", self.on_quit)):
            item = Gtk.SeparatorMenuItem() if label is None else Gtk.MenuItem(label=label)
            if fn:
                item.connect("activate", lambda _w, f=fn: f())
            menu.append(item)
        menu.show_all()
        return menu

    def _xapp(self) -> bool:
        import gi
        gi.require_version("XApp", "1.0")
        from gi.repository import XApp
        if not XApp.StatusIcon.any_monitors():
            return False
        icon = XApp.StatusIcon()
        icon.set_name("davibemanager")
        icon.set_icon_name(str(ICON))
        icon.set_tooltip_text("DA Vibe Manager")
        icon.set_secondary_menu(self._menu())

        def activate(_icon, button, _time):
            if button == 1:
                self.on_open()
        icon.connect("activate", activate)
        icon.set_visible(True)
        self._icon, self.kind = icon, "xapp"
        return True

    def _ayatana(self) -> bool:
        return self._indicator("AyatanaAppIndicator3", "ayatana")

    def _appindicator(self) -> bool:
        # the original libappindicator, with the same API, which Arch packages as well as Ayatana's (KDE's
        # tray speaks its protocol, StatusNotifierItem)
        return self._indicator("AppIndicator3", "appindicator")

    def _indicator(self, module: str, kind: str) -> bool:
        import importlib
        import gi
        try:
            gi.require_version(module, "0.1")
            AI = importlib.import_module(f"gi.repository.{module}")
        except (ValueError, ImportError):
            self._missing.add(module)        # its typelib isn't installed
            raise
        if not _tray_host():
            return False
        ind = AI.Indicator.new("davibemanager", str(ICON), AI.IndicatorCategory.APPLICATION_STATUS)
        ind.set_title("DA Vibe Manager")
        menu = self._menu()
        ind.set_menu(menu)
        ind.set_secondary_activate_target(menu.get_children()[0])   # middle click opens the window
        ind.set_status(AI.IndicatorStatus.ACTIVE)
        self._icon, self.kind = ind, kind
        return True

    def attention(self, on: bool) -> None:
        """Mark the icon while the assistant is waiting for the user (where the tray can show it)."""
        if self.kind == "xapp":
            self._icon.set_tooltip_text("DA Vibe Manager: waiting for you" if on else "DA Vibe Manager")


# notifications waiting for the notifier's thread: a few at most (it may be stuck on one the desktop doesn't answer)
_NOTES: queue.Queue = queue.Queue(maxsize=8)
_notifier: threading.Thread | None = None
_notifier_lock = threading.Lock()


def notify(title: str, body: str) -> bool:
    """A desktop notification, handed to a thread of its own that shows it (libnotify): whether it was taken (not
    when a few are still waiting, behind one the desktop doesn't answer). Until Nov 2026 it was shown on the thread
    that asked, the event loop's: libnotify asks the notification service over D-Bus and waits for its answer, up
    to D-Bus's 25 seconds where it doesn't come, with the window, the gateway and every podman call waiting too."""
    global _notifier
    with _notifier_lock:
        if _notifier is None or not _notifier.is_alive():
            _notifier = threading.Thread(target=_show_notes, daemon=True, name="davibemanager-notify")
            _notifier.start()
    try:
        _NOTES.put_nowait((title, body))
    except queue.Full:
        return False            # a missed notification is no reason to wait
    return True


def _show_notes() -> None:
    while True:
        title, body = _NOTES.get()
        _show(title, body)


def _show(title: str, body: str) -> bool:
    """A desktop notification (libnotify): whether it was shown (not when there's no notification service)."""
    try:
        import gi
        gi.require_version("Notify", "0.7")
        from gi.repository import GLib, Notify
        if not Notify.is_initted():
            Notify.init("DA Vibe Manager")
        n = Notify.Notification.new(title, body, str(ICON))
        # our own desktop entry (the window's): libnotify would name the default GApplication's instead,
        # and pywebview's has no id, which makes a hint of nothing and the notification fail
        n.set_hint("desktop-entry", GLib.Variant("s", GLib.get_prgname() or "davibemanager"))
        return bool(n.show())
    except Exception:  # noqa: BLE001 - a missed notification is no reason to interrupt anything
        return False


# ---------------------------------------------------------------- no AppIndicator library: said once

def os_release(paths: tuple[str, ...] = ("/etc/os-release", "/usr/lib/os-release")) -> dict[str, str]:
    """The system's os-release (the first of `paths` there is), as a dict: {} if there's none."""
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out = {}
        for line in text.splitlines():
            name, eq, value = line.strip().partition("=")
            if eq and name and not name.startswith("#"):
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                out[name] = value
        return out
    return {}


def distribution(release: dict[str, str]) -> str:
    """Whose packages the system takes (a key of INDICATOR_INSTALL), from os-release's ID and ID_LIKE: "" where it
    is none of theirs, or RHEL or its kin, whose packages (EPEL's) weren't checked."""
    ids = [w.lower() for w in (release.get("ID", "") + " " + release.get("ID_LIKE", "")).split()]
    if {"rhel", "centos"} & set(ids):
        return ""
    for w in ids:
        if w == "arch":
            return "arch"
        if w == "fedora":
            return "fedora"
        if w in ("debian", "ubuntu"):
            return "debian"
        if w == "opensuse" or w.startswith("opensuse-"):
            return "opensuse"
    return ""


def library_notice(release: dict[str, str]) -> tuple[str, str]:
    """The notification that says the tray icon needs an AppIndicator library, and what to install for one: the
    distribution's package where INDICATOR_INSTALL knows it, else the library and its typelib by name."""
    install = INDICATOR_INSTALL.get(distribution(release))
    if install:
        needs, how = "the Ayatana AppIndicator library", f" ({install})"
    else:
        needs = ("the Ayatana AppIndicator library for GTK 3 and its GObject introspection data "
                 "(AyatanaAppIndicator3 0.1)")
        how = " from your distribution's packages"
    body = (f"The tray icon needs {needs}, which isn't installed. Until it is, closing the window quits DA Vibe "
            f"Manager. Install it{how}, then quit DA Vibe Manager and open it again.")
    return "DA Vibe Manager has no tray icon here", body


def _gvariant_text(text: str) -> str:
    """`text` as a GVariant string in its text form (what gdbus call reads), quoted and escaped."""
    escaped = text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n")
    return f"'{escaped}'"


def tell_desktop(summary: str, body: str) -> bool:
    """`summary` and `body` as a desktop notification: whether the notification service took it. By gdbus (GLib's
    own, there wherever the window opens, where libnotify's typelib may not be), each parameter typed (a bare -1
    is taken by gdbus for an option), as DA Private Coder sends this one; on the thread that asks, which is never
    the GTK main thread nor the event loop: gdbus is told NOTIFY_SECONDS, and one that hasn't ended a second after
    is ended (procs.run)."""
    from . import procs
    from .hostenv import host_env
    argv = ["gdbus", "call", "--session", "--timeout", str(NOTIFY_SECONDS), "--dest", "org.freedesktop.Notifications",
            "--object-path", "/org/freedesktop/Notifications", "--method", "org.freedesktop.Notifications.Notify",
            _gvariant_text("DA Vibe Manager"), "uint32 0", _gvariant_text(str(ICON)), _gvariant_text(summary),
            _gvariant_text(body), "@as []", "@a{sv} {}", "int32 -1"]
    try:
        done = procs.run(argv, timeout=NOTIFY_SECONDS + 1, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, env=host_env())
    except (OSError, subprocess.TimeoutExpired):     # no gdbus here, or no answer in time
        return False
    return done.returncode == 0 and done.stdout.strip().startswith(b"(uint32")


def _host_there() -> bool:
    """_tray_host(), and False where the session bus can't be asked."""
    try:
        return _tray_host()
    except Exception:  # noqa: BLE001 - no session bus, or no answer within its second: nothing would show an icon
        return False


def tell_of_library(told: Callable[[], bool], remember: Callable[[], None]) -> bool:
    """Where there's no tray because neither AppIndicator library is installed (Tray.library_missing), say once, as
    a desktop notification, that the icon needs one and what to install: only if told() says it hasn't been said
    yet, and only where something on the desktop would show the icon (_tray_host). remember() is called once the
    notification service has taken it. On a thread of its own (Desktop.tell_of_tray_library): the session bus and
    the notification service may each wait. Whether it was shown."""
    if told() or not _host_there():
        return False
    if not tell_desktop(*library_notice(os_release())):
        return False                          # not shown: said at a later start
    remember()
    return True


AUTOSTART = """[Desktop Entry]
Type=Application
Name=DA Vibe Manager
Comment=Your Linux helper, in the tray
Exec={exec} --hidden
Icon={icon}
X-GNOME-Autostart-enabled=true
NoDisplay=false
"""


def autostart_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "autostart" / "davibemanager.desktop"


def _lasting_icon() -> str:
    """The icon for the autostart entry, where it stays: ICON is inside the AppImage's mount when
    running from one, a folder that is gone once the app quits."""
    from .config import data_dir, write_private
    dest = data_dir() / "icons" / "davibemanager.svg"
    try:
        data = ICON.read_bytes()
        if not dest.is_file() or dest.read_bytes() != data:
            dest.parent.mkdir(parents=True, exist_ok=True)
            write_private(dest, data, mode=0o644)
        return str(dest)
    except OSError:
        return str(ICON)


def set_autostart(on: bool, exec_line: str) -> None:
    path = autostart_path()
    if on:
        from .config import write_private
        path.parent.mkdir(parents=True, exist_ok=True)
        # read by the desktop as it starts (0644, as before), whole or not at all
        write_private(path, AUTOSTART.format(exec=exec_line, icon=_lasting_icon()), mode=0o644)
    else:
        path.unlink(missing_ok=True)


def refresh_autostart(exec_line: str) -> None:
    """If the app starts with the computer, make that start this copy: the user may have turned it
    on in another (from source, or an AppImage since moved or replaced by a newer one)."""
    path = autostart_path()
    try:
        if path.is_file() and path.read_text() != AUTOSTART.format(exec=exec_line, icon=_lasting_icon()):
            set_autostart(True, exec_line)
    except OSError:
        pass
