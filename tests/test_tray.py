"""Starting with the computer: the autostart entry starts the copy that is running now. The tray, where something
shows one; where there's none only because no AppIndicator library is installed, on a desktop that would show its
icon, a notification says once what to install for one. Neither the session bus nor the notification service is
asked: stand-ins answer for both."""

import os
import socket
import threading

import pytest

from davibemanager import app, backup, config, tray


def test_autostart_follows_the_running_copy_and_keeps_an_icon_that_lasts(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(config, "data_dir", lambda: tmp_path / "data")
    tray.refresh_autostart("'/home/u/Applications/DAVibeManager.AppImage'")
    assert not tray.autostart_path().exists()          # off stays off
    tray.set_autostart(True, "/usr/bin/python3 -m davibemanager")
    tray.refresh_autostart("'/home/u/AppImages/davibemanager.appimage'")   # moved by Gear Lever, say
    text = tray.autostart_path().read_text()
    assert "Exec='/home/u/AppImages/davibemanager.appimage' --hidden" in text
    icon = next(line.split("=", 1)[1] for line in text.splitlines() if line.startswith("Icon="))
    assert icon == str(tmp_path / "data" / "icons" / "davibemanager.svg")
    assert open(icon, "rb").read() == tray.ICON.read_bytes()


def _name(monkeypatch, tmp_path):
    """A single-instance name of the test's own, so the app running on this computer is never reached."""
    name = f"\0davibemanager-test-{os.getpid()}-{tmp_path.name}".encode()
    monkeypatch.setattr(tray, "_socket_name", lambda: name)
    return name


def test_a_second_launch_hands_over_to_the_first(monkeypatch, tmp_path):
    _name(monkeypatch, tmp_path)
    shown = threading.Event()
    assert tray.claim_single_instance(shown.set) is True
    assert tray.claim_single_instance(lambda: None) is False
    assert shown.wait(5)


def test_a_name_another_user_took_makes_no_copy_of_this_ones_exit(monkeypatch, tmp_path):
    """Anyone on this computer may bind an abstract name: taking this user's, another user made every launch
    think a copy was running, and exit."""
    name = _name(monkeypatch, tmp_path)
    squatter = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    squatter.bind(name)
    squatter.listen(1)
    real = tray.peer_uid
    monkeypatch.setattr(tray, "peer_uid", lambda sock: real(sock) + 1)      # as another user's would read
    try:
        assert tray.claim_single_instance(lambda: None) is True
        squatter.settimeout(2)
        conn, _ = squatter.accept()
        assert conn.recv(16) == b""                                          # nothing was handed to it
        conn.close()
    finally:
        squatter.close()


def test_only_this_users_launches_bring_the_window_up(monkeypatch, tmp_path):
    name = _name(monkeypatch, tmp_path)
    shown = threading.Event()
    real = tray.peer_uid
    monkeypatch.setattr(tray, "peer_uid", lambda sock: real(sock) + 1)
    assert tray.claim_single_instance(shown.set) is True
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:                  # "another user's" launch
        c.connect(name)
        try:
            c.sendall(b"show\n")
        except (BrokenPipeError, ConnectionResetError):
            pass                    # the app may close another user's connection before the word arrives
    assert not shown.wait(0.5)
    assert real(socket.socketpair()[0]) == os.getuid()


def test_an_appindicator_counts_only_where_something_shows_it(monkeypatch):
    """Stock GNOME has AppIndicator's library but nothing that shows one: closing the window would hide
    it to an icon no one can see."""
    import sys
    import types
    made = []
    module = types.SimpleNamespace(Indicator=types.SimpleNamespace(new=lambda *a: made.append(a)))
    monkeypatch.setitem(sys.modules, "gi.repository.FakeIndicator3", module)
    gi = types.SimpleNamespace(require_version=lambda *a: None)
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setattr(tray, "_tray_host", lambda: False)
    t = tray.Tray.__new__(tray.Tray)
    t.kind, t._icon = "", None
    assert t._indicator("FakeIndicator3", "ayatana") is False and not made and t.kind == ""


def test_a_notification_names_the_apps_own_desktop_entry(monkeypatch):
    import sys
    import types
    hints, shown = {}, []

    class Notification:
        @staticmethod
        def new(title, body, icon):
            return Notification()

        def set_hint(self, key, value):
            hints[key] = value

        def show(self):
            shown.append(True)
            return True
    notify = types.SimpleNamespace(is_initted=lambda: True, init=lambda name: None, Notification=Notification)
    glib = types.SimpleNamespace(get_prgname=lambda: "davibemanager", Variant=lambda kind, v: (kind, v))
    monkeypatch.setitem(sys.modules, "gi", types.SimpleNamespace(require_version=lambda *a: None))
    monkeypatch.setitem(sys.modules, "gi.repository", types.SimpleNamespace(GLib=glib, Notify=notify))
    assert tray._show("Built", "Ready") is True and shown
    assert hints["desktop-entry"] == ("s", "davibemanager")


def test_a_notification_is_shown_off_the_thread_that_asked(monkeypatch):
    """libnotify waits for the notification service's answer over D-Bus, up to 25 seconds where it doesn't come: it
    was shown on the event loop, which the window, the gateway and every podman call share. One stuck holds up the
    next few, never the caller; more than a few waiting are dropped."""
    import threading
    import time

    import queue
    gate, picked, shown = threading.Event(), threading.Event(), []

    def show(title, body):
        picked.set()
        gate.wait(10)
        shown.append(title)
        return True
    monkeypatch.setattr(tray, "_show", show)
    monkeypatch.setattr(tray, "_NOTES", queue.Queue(maxsize=2))
    monkeypatch.setattr(tray, "_notifier", None)
    try:
        started = time.monotonic()
        taken = [tray.notify("n0", "")]
        assert picked.wait(3)                                          # the desktop doesn't answer this one
        taken += [tray.notify(f"n{i}", "") for i in range(1, 5)]
        assert time.monotonic() - started < 0.5
        assert taken[:3] == [True, True, True] and taken[-1] is False   # one being shown, two waiting, the rest dropped
    finally:
        gate.set()
    deadline = time.monotonic() + 3
    while len(shown) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert shown == ["n0", "n1", "n2"]


def test_a_copy_that_is_ending_gives_its_name_up_for_the_next_launch(monkeypatch, tmp_path):
    """A thread let go on a desktop's gvfs share that had gone kept the ending app's process for half a minute, until
    the share's daemon gave up (Fedora 44, Nov 2026), and its single-instance name with it: a launch meanwhile was told
    the app was running, its window brought up, and there was no window. The name is given up as the app ends."""
    import pytest

    from davibemanager import app
    _name(monkeypatch, tmp_path)
    assert tray.claim_single_instance(lambda: None) is True
    monkeypatch.setattr(app, "_lingering", lambda: False)
    with pytest.raises(SystemExit):
        app.leave(0)
    try:
        assert tray.claim_single_instance(lambda: None) is True         # a launch now starts a copy of its own
    finally:
        tray.release_single_instance()
    tray.release_single_instance()                                      # (nothing held: nothing to do)


# ---------------------------------------------------------------- no AppIndicator library: said once

class FakeIndicator:
    """An AppIndicator module (gi.repository.AyatanaAppIndicator3 or AppIndicator3) that makes nothing real."""
    class IndicatorCategory:
        APPLICATION_STATUS = 0

    class IndicatorStatus:
        ACTIVE = 1

    class Indicator:
        @staticmethod
        def new(*a):
            return type("I", (), {"__getattr__": lambda self, name: lambda *a: None})()


def gi_with(monkeypatch, installed: set[str], host: bool):
    """GObject introspection with only `installed` of the AppIndicator namespaces (and no XApp tray), and a desktop
    whose session bus has a StatusNotifierWatcher or not (`host`): neither GI nor the bus is really asked."""
    import sys
    import types

    def require_version(namespace, version):
        if namespace not in installed:
            raise ValueError(f"Namespace {namespace} not available")
    monkeypatch.setitem(sys.modules, "gi", types.SimpleNamespace(require_version=require_version))
    for namespace in tray.INDICATORS:
        if namespace in installed:
            monkeypatch.setitem(sys.modules, f"gi.repository.{namespace}", FakeIndicator)
        else:
            monkeypatch.delitem(sys.modules, f"gi.repository.{namespace}", raising=False)
    monkeypatch.setattr(tray.Tray, "_xapp", lambda self: False)
    monkeypatch.setattr(tray.Tray, "_menu", lambda self: type("M", (), {"get_children": lambda self: [None]})())
    monkeypatch.setattr(tray, "_tray_host", lambda: host)


def made_tray():
    return tray.Tray(on_open=lambda: None, on_new_chat=lambda: None, on_quit=lambda: None)


@pytest.mark.parametrize("installed, host, kind, missing", [
    (set(), True, "", True),                                         # neither library: installing one would help
    (set(), False, "", True),                                        # (whether anything would show it is asked later)
    ({"AyatanaAppIndicator3"}, False, "", False),                    # the library, but nothing shows its icon
    ({"AyatanaAppIndicator3"}, True, "ayatana", False),
    ({"AppIndicator3"}, True, "appindicator", False),                # the original's is just as good
])
def test_the_tray_knows_whether_it_has_none_because_no_appindicator_library_is_installed(
        monkeypatch, installed, host, kind, missing):
    gi_with(monkeypatch, installed, host)
    t = made_tray()
    assert t.kind == kind and t.available is bool(kind) and t.library_missing is missing


class Said:
    """tell_desktop's stand-in: what would have been shown (the real one would reach the desktop)."""
    def __init__(self, takes=True):
        self.shown: list[tuple[str, str]] = []
        self.takes = takes

    def __call__(self, summary, body):
        self.shown.append((summary, body))
        return self.takes


CACHYOS = {"NAME": "CachyOS Linux", "ID": "cachyos", "ID_LIKE": "arch"}


def started(settings, monkeypatch, *, installed=frozenset(), host=True, release=CACHYOS, takes=True) -> Said:
    """One start of the window's tray (stubbed GI, bus and notifications), with `settings` as the app's: what the
    desktop was shown. What was said is remembered as the app does it, by the engine (remember_tray_library)."""
    from davibemanager.engine import Engine

    gi_with(monkeypatch, set(installed), host)
    said = Said(takes)
    monkeypatch.setattr(tray, "tell_desktop", said)
    monkeypatch.setattr(tray, "os_release", lambda: release)
    engine = Engine.__new__(Engine)
    engine.cfg, saved = config.Config(settings=settings), []
    engine._save_config = saved.append
    d = app.Desktop()
    d.tray = made_tray()
    thread = d.tell_of_tray_library(lambda: settings.told_tray_library, engine.remember_tray_library)
    if thread is not None:
        thread.join(5)
        assert not thread.is_alive()
    assert len(saved) == (1 if said.shown and takes else 0)
    return said


def test_with_no_appindicator_library_where_a_tray_would_show_it_a_notification_says_what_to_install_once(monkeypatch):
    settings = config.Settings()
    said = started(settings, monkeypatch)
    assert said.shown == [("DA Vibe Manager has no tray icon here",
                           "The tray icon needs the Ayatana AppIndicator library, which isn't installed. Until it is, "
                           "closing the window quits DA Vibe Manager. Install it (sudo pacman -S "
                           "libayatana-appindicator), then quit DA Vibe Manager and open it again.")]
    assert settings.told_tray_library is True
    assert started(settings, monkeypatch).shown == []                 # the next start says nothing


def test_that_it_was_said_is_saved_with_the_settings_and_read_back():
    settings = config.Settings()
    settings.told_tray_library = True
    assert config.from_dict(config.Config(settings=settings).to_dict()).settings.told_tray_library is True
    assert config.Settings().told_tray_library is False


def test_with_no_appindicator_library_and_nothing_to_show_a_tray_icon_nothing_is_said(monkeypatch):
    """GNOME without the AppIndicator extension, say: the library alone wouldn't give it a tray."""
    settings = config.Settings()
    assert started(settings, monkeypatch, host=False).shown == []
    assert settings.told_tray_library is False                        # said once there is one, if ever


@pytest.mark.parametrize("installed", [{"AyatanaAppIndicator3"}, {"AppIndicator3"}])
@pytest.mark.parametrize("host", [True, False])
def test_with_an_appindicator_library_nothing_is_said(monkeypatch, installed, host):
    settings = config.Settings()
    assert started(settings, monkeypatch, installed=installed, host=host).shown == []
    assert settings.told_tray_library is False


def test_once_it_has_been_said_it_isnt_again_and_the_bus_isnt_asked(monkeypatch):
    settings = config.Settings(told_tray_library=True)
    asked: list = []
    gi_with(monkeypatch, set(), True)
    monkeypatch.setattr(tray, "_tray_host", lambda: asked.append(1) or True)
    said = Said()
    monkeypatch.setattr(tray, "tell_desktop", said)
    d = app.Desktop()
    d.tray = made_tray()
    d.tell_of_tray_library(lambda: settings.told_tray_library, lambda: None).join(5)
    assert said.shown == [] and asked == []


def test_a_notification_the_desktop_didnt_take_is_said_at_the_next_start(monkeypatch):
    settings = config.Settings()
    assert len(started(settings, monkeypatch, takes=False).shown) == 1
    assert settings.told_tray_library is False
    assert len(started(settings, monkeypatch).shown) == 1 and settings.told_tray_library is True


def test_a_restore_from_another_computer_keeps_whether_this_one_was_told(tmp_path):
    """Whether the library is installed is this computer's own: a backup made where the notification was shown
    doesn't silence it here, nor one made before it was shown bring it back."""
    unpacked = tmp_path / "unpacked"
    (unpacked / "config").mkdir(parents=True)
    (unpacked / "data").mkdir()
    there = config.Config()
    there.settings.told_tray_library, there.settings.theme = True, "light"
    config.save(there, unpacked / "config" / "config.toml")
    cfg, _ = backup.settle(unpacked, config.Config())
    assert cfg.settings.told_tray_library is False and cfg.settings.theme == "light"
    here = config.Config()
    here.settings.told_tray_library = True
    there.settings.told_tray_library = False
    config.save(there, unpacked / "config" / "config.toml")
    assert backup.settle(unpacked, here)[0].settings.told_tray_library is True


def test_the_notification_is_sent_off_the_thread_that_made_the_window(monkeypatch):
    """The session bus and the notification service may each keep it waiting: the window's start (pywebview's
    on_started) hands it on at once, and goes on to the window's signal handlers."""
    import inspect
    import time

    gi_with(monkeypatch, set(), True)
    where: list = []

    def slow(summary, body):
        time.sleep(2)
        where.append(threading.current_thread().name)
        return True
    monkeypatch.setattr(tray, "tell_desktop", slow)
    d = app.Desktop()
    d.tray = made_tray()
    began = time.monotonic()
    thread = d.tell_of_tray_library(lambda: False, lambda: None)
    assert time.monotonic() - began < 0.3
    thread.join(5)
    assert where == ["tray-library"]
    source = inspect.getsource(app.main)
    assert "desktop.tell_of_tray_library(lambda: cfg.settings.told_tray_library, remember_tray_library)" in source
    assert "engine.loop.call_soon_threadsafe(engine.remember_tray_library)" in source


def test_where_there_is_a_tray_or_no_tray_yet_nothing_is_started():
    d = app.Desktop()
    assert d.tell_of_tray_library(lambda: False, lambda: None) is None          # no tray made (the browser)
    d.tray = type("Shown", (), {"available": True, "library_missing": False})()
    assert d.tell_of_tray_library(lambda: False, lambda: None) is None


ZYPPER = "sudo zypper install typelib-1_0-AyatanaAppIndicator3-0_1"


@pytest.mark.parametrize("release, install", [
    (CACHYOS, "sudo pacman -S libayatana-appindicator"),
    ({"ID": "arch"}, "sudo pacman -S libayatana-appindicator"),
    ({"ID": "omarchy", "ID_LIKE": "arch"}, "sudo pacman -S libayatana-appindicator"),
    ({"ID": "fedora", "VERSION_ID": "44"}, "sudo dnf install libayatana-appindicator-gtk3"),
    ({"ID": "ubuntu", "ID_LIKE": "debian"}, "sudo apt install gir1.2-ayatanaappindicator3-0.1"),
    ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}, "sudo apt install gir1.2-ayatanaappindicator3-0.1"),
    ({"ID": "debian"}, "sudo apt install gir1.2-ayatanaappindicator3-0.1"),
    ({"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse"}, ZYPPER),
    ({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}, ZYPPER),
])
def test_the_package_named_is_the_distributions_own(release, install):
    _, body = tray.library_notice(release)
    assert f"Install it ({install}), then" in body


def test_omarchys_card_names_the_same_package():
    """Omarchy's card in My apps offers the tray's library too (omarchy.py): the notification names the same one."""
    from davibemanager import omarchy
    assert "libayatana-appindicator" in omarchy.PACKAGES
    assert tray.INDICATOR_INSTALL["arch"] == "sudo pacman -S libayatana-appindicator"


@pytest.mark.parametrize("release", [{}, {"ID": "gentoo"}, {"ID": "nixos"}, {"ID": "sles", "ID_LIKE": "suse"},
                                     {"ID": "almalinux", "ID_LIKE": "rhel centos fedora"},
                                     {"ID": "rhel", "ID_LIKE": "fedora"}])
def test_elsewhere_the_library_is_named(release):
    """Where its package's name wasn't checked (RHEL and its kin take theirs from EPEL), none is guessed."""
    _, body = tray.library_notice(release)
    assert ("the Ayatana AppIndicator library for GTK 3 and its GObject introspection data "
            "(AyatanaAppIndicator3 0.1)") in body
    assert "sudo" not in body and "Install it from your distribution's packages, then" in body


def test_os_release_is_read_as_systemd_writes_it(tmp_path):
    f = tmp_path / "os-release"
    f.write_text('# a comment\nNAME="CachyOS Linux"\nID=cachyos\nID_LIKE=\'arch\'\n\nBUILD_ID=rolling\n')
    release = tray.os_release((str(tmp_path / "none"), str(f)))          # /etc's, else /usr/lib's
    assert release == {"NAME": "CachyOS Linux", "ID": "cachyos", "ID_LIKE": "arch", "BUILD_ID": "rolling"}
    assert tray.distribution(release) == "arch"
    assert tray.os_release((str(tmp_path / "none"),)) == {}


# ---------------------------------------------------------------- the notification itself: gdbus

def fake_gdbus(tmp_path, monkeypatch, script: str):
    """A gdbus of the test's first on PATH: the real one would reach the desktop's notification service."""
    bin_dir = tmp_path / "gdbus-bin"
    bin_dir.mkdir()
    (bin_dir / "gdbus").write_text("#!/bin/sh\n" + script)
    (bin_dir / "gdbus").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return tmp_path / "argv"


def test_the_notification_is_sent_by_gdbus_each_parameter_typed(tmp_path, monkeypatch):
    argv = fake_gdbus(tmp_path, monkeypatch, f'for a in "$@"; do printf "%s\\n" "$a"; done > {tmp_path / "argv"}\n'
                                             'echo "(uint32 7,)"\n')
    assert tray.tell_desktop("A summary", "It's a body") is True
    sent = argv.read_text().splitlines()
    assert sent[:5] == ["call", "--session", "--timeout", str(tray.NOTIFY_SECONDS), "--dest"]
    assert "org.freedesktop.Notifications.Notify" in sent
    assert sent[-8:] == ["'DA Vibe Manager'", "uint32 0", f"'{tray.ICON}'", "'A summary'", "'It\\'s a body'",
                         "@as []", "@a{sv} {}", "int32 -1"]
    assert "-1" not in sent                                            # gdbus would take it for an option


@pytest.mark.parametrize("script", ["exit 1\n", "echo 'Error: no such name'\n"])
def test_a_notification_the_service_didnt_take_is_said_so(tmp_path, monkeypatch, script):
    fake_gdbus(tmp_path, monkeypatch, script)
    assert tray.tell_desktop("A summary", "A body") is False


def test_without_gdbus_nothing_is_sent(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert tray.tell_desktop("A summary", "A body") is False


def test_a_notification_service_that_doesnt_answer_is_waited_for_within_the_limit(tmp_path, monkeypatch):
    import time

    pid = tmp_path / "pid"
    fake_gdbus(tmp_path, monkeypatch, f"echo $$ > {pid}\nexec sleep 60\n")
    monkeypatch.setattr(tray, "NOTIFY_SECONDS", 0.5)
    began = time.monotonic()
    assert tray.tell_desktop("A summary", "A body") is False
    assert time.monotonic() - began < 3
    gone = int(pid.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(gone, 0)                                               # killed, and reaped
