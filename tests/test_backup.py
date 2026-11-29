"""Backups: everything the user has here, encrypted with their password, to restore on this computer
or another and go on having and looking after their apps."""

import io
import json
import os
import tarfile
import time

import pytest

from davibemanager import apps, backup, config, creds, delivery
from davibemanager.conversation import Conversation
from davibemanager.workspace import podman as _podman

REAL_RUN = _podman.run          # before no_real_podman stands in for it (a test runs a fake podman)
from davibemanager.models import UserError

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def quick_scrypt(monkeypatch):
    """The real cost is for people guessing; tests make many."""
    monkeypatch.setattr(backup, "SCRYPT", {"n": 1 << 10, "r": 8, "p": 1})


def an_app(name="gThumb", builds=("D1",), installed="D1", size=10):
    a = apps.create(name, "appimage", f"https://gitlab.gnome.org/GNOME/{name.lower()}.git", base_ref="3.12.6")
    apps.write_file(a["id"], "changes/zoom.patch", "From abc Mon Sep 17 00:00:00 2001\nSubject: [PATCH] Zoom\n")
    apps.write_file(a["id"], "build.sh", "meson setup build\n")
    for did in builds:
        d = delivery.root_dir() / did
        d.mkdir(parents=True)
        (d / f"{name}.AppImage").write_bytes(os.urandom(size))
        delivery.record(d, {"kind": "appimage", "name": name, "version": f"3.12.6-dvm{did[1:]}", "file": f"{name}.AppImage",
                            "status": "installed" if did == installed else "replaced", "app": a["id"],
                            "installed_to": "/home/u/Applications/x.AppImage", "installed_via": "menu"})
    return apps.save({**a, "changes": [{"id": "zoom", "title": "Drag a box to zoom", "patch_ids": []}], "builds": list(builds),
                      "installed": {"build": installed, "version": "3.12.6-dvm1", "via": "menu"} if installed else None})


def make(tmp_path, cfg=None, sessions=None, name="b.dvmbackup"):
    dest = tmp_path / name
    manifest, private = backup.write_backup(dest, PASSWORD, cfg or config.Config(), sessions)
    assert private                          # (a folder of this computer's own: readable by this user alone)
    return dest, manifest


def test_a_backup_opens_only_with_its_password_and_holds_each_apps_build(tmp_path):
    an_app(builds=("D1", "D2"), installed="D2", size=3 << 20)          # bigger than a chunk
    creds.set_secret("provider", "NanoGPT", "sk-1")
    cfg = config.Config(providers=[config.Provider("NanoGPT", "https://nano-gpt.com/api/v1")])
    dest, manifest = make(tmp_path, cfg)
    assert manifest["builds"] == ["D2"] and manifest["keys"] == ["NanoGPT"] and manifest["apps"][0]["name"] == "gThumb"
    assert oct(dest.stat().st_mode & 0o777) == "0o600"
    assert b"gThumb" not in dest.read_bytes() and b"sk-1" not in dest.read_bytes()     # all of it encrypted
    with pytest.raises(backup.BackupError, match="password doesn't open"):
        backup.read_backup(dest, "not the password")
    out = tmp_path / "out"
    assert backup.read_backup(dest, PASSWORD, out)["builds"] == ["D2"]
    assert (out / "data/deliveries/D2/gThumb.AppImage").read_bytes() == (delivery.root_dir() / "D2/gThumb.AppImage").read_bytes()
    assert not (out / "data/deliveries/D1").exists()                    # an older build: made again if wanted
    assert (out / "data/apps/gthumb/changes/zoom.patch").is_file()
    assert json.loads((out / "secrets.json").read_text())["providers"] == {"NanoGPT": "sk-1"}


def chunks(raw: bytes) -> tuple[bytes, list[bytes]]:
    head_len = len(backup.MAGIC) + 4 + int.from_bytes(raw[len(backup.MAGIC):len(backup.MAGIC) + 4], "big")
    head, rest, out = raw[:head_len], raw[head_len:], []
    while rest:
        n = int.from_bytes(rest[:4], "big")
        out.append(rest[:4 + n])
        rest = rest[4 + n:]
    return head, out


@pytest.mark.parametrize("damage", ["flip", "cut", "swap"])
def test_a_backup_changed_cut_short_or_reordered_is_refused(tmp_path, damage):
    an_app(size=3 << 20)
    dest, _ = make(tmp_path)
    head, parts = chunks(dest.read_bytes())
    assert len(parts) >= 3
    if damage == "flip":
        mid = bytearray(parts[1])
        mid[100] ^= 1
        parts[1] = bytes(mid)
    elif damage == "cut":
        parts = parts[:-1]                      # what's left still reads as chunks: but none is the last
    else:
        parts[0], parts[1] = parts[1], parts[0]
    dest.write_bytes(head + b"".join(parts))
    with pytest.raises(backup.BackupError, match="damaged|cut short|password"):
        backup.read_backup(dest, PASSWORD, tmp_path / "out")


def test_a_backup_cut_short_says_so_not_that_the_password_is_wrong(tmp_path):
    """One cut within its second chunk (a big backup copied off a drive pulled out too soon) said the right
    password didn't open it."""
    an_app(size=3 << 20)
    dest, _ = make(tmp_path)
    raw = dest.read_bytes()
    head, parts = chunks(raw)
    dest.write_bytes(raw[:len(head) + len(parts[0]) + 1000])
    with pytest.raises(backup.BackupError, match="cut short"):
        backup.read_backup(dest, PASSWORD)
    with pytest.raises(backup.BackupError, match="password doesn't open"):
        backup.read_backup(dest, "not the password")


@pytest.mark.parametrize("kdf", [{"r": 1 << 20}, {"p": 1 << 12}, {"n": 1 << 22}, {"n": 1000}, {"r": "8"}, {"nonce": "AAAAAAAA"}])
def test_a_backup_whose_header_asks_too_much_of_this_computer_is_refused(tmp_path, kdf):
    """The key's cost comes from the file: a made-up one must not take all the memory or hours."""
    an_app()
    dest, _ = make(tmp_path)
    raw = dest.read_bytes()
    head_len = int.from_bytes(raw[len(backup.MAGIC):len(backup.MAGIC) + 4], "big")
    info = json.loads(raw[len(backup.MAGIC) + 4:len(backup.MAGIC) + 4 + head_len])
    header = json.dumps({**info, **kdf}).encode()
    dest.write_bytes(backup.MAGIC + len(header).to_bytes(4, "big") + header + raw[len(backup.MAGIC) + 4 + head_len:])
    started = time.monotonic()
    with pytest.raises(backup.BackupError, match="damaged"):
        backup.read_backup(dest, PASSWORD)
    assert time.monotonic() - started < 2


def test_nothing_in_a_backup_goes_outside_its_own_layout(tmp_path):
    dest = tmp_path / "evil.dvmbackup"
    with open(dest, "wb") as f:
        sealed = backup.Sealed(f, PASSWORD, {})
        with tarfile.open(fileobj=sealed, mode="w|") as tar:
            def add(name, data=b"x", kind=tarfile.REGTYPE, link=""):
                ti = tarfile.TarInfo(name)
                ti.type, ti.linkname, ti.size = kind, link, len(data) if kind == tarfile.REGTYPE else 0
                tar.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
            add("manifest.json", b'{"format": 1}')
            add("../outside.txt")
            add("/tmp/absolute.txt")
            add("data/link", kind=tarfile.SYMTYPE, link="/etc/passwd")
            add("elsewhere/file.txt")
            add("data/apps/ok.txt")
        sealed.close()
    out = tmp_path / "out"
    backup.read_backup(dest, PASSWORD, out)
    assert sorted(str(p.relative_to(out)) for p in out.rglob("*")) == ["data", "data/apps", "data/apps/ok.txt"]
    assert not (tmp_path / "outside.txt").exists()


async def test_restored_on_another_computer_the_apps_chats_and_key_are_back(env, tmp_path, memory_keyring):
    engine, _, _ = env
    engine.cfg.providers = [config.Provider("NanoGPT", "https://nano-gpt.com/api/v1")]
    creds.set_secret("provider", "NanoGPT", "sk-old-computer")
    engine.cfg.settings.theme = "light"
    an_app()
    engine.conv.title = "Zoom in gThumb"
    engine.conv.chat.append({"kind": "user", "text": "Make it zoom", "at": 1})
    engine.conv.session = "sess-1"
    engine._persist()
    sessions = tmp_path / "sessions" / "-work"
    sessions.mkdir(parents=True)
    (sessions / "sess-1.jsonl").write_text('{"type": "user"}\n')
    dest, _ = backup.write_backup(tmp_path / "b.dvmbackup", PASSWORD, engine.cfg, tmp_path / "sessions"), None
    # the other computer: its own folder for apps, a different app of its own, another key
    memory_keyring.store.clear()
    engine.cfg.settings.install_dir, engine.cfg.settings.theme = "/other/Apps", "dark"
    apps.create("mpv", "appimage", "https://github.com/mpv-player/mpv.git")
    out = await engine.backups.restore(tmp_path / "b.dvmbackup", PASSWORD)
    assert [a["name"] for a in out["apps"]] == ["gThumb"] and out["aside"].endswith(out["aside"][-15:])
    # its apps, ready to install here (not installed here yet)
    a = apps.load("gthumb")
    assert a["installed"] is None and a["restored"]["version"] == "3.12.6-dvm1"
    meta = delivery.load(delivery.root_dir() / "D1")
    assert meta["status"] == "new" and "installed_to" not in meta
    assert apps.load("mpv") is None                                    # what was here: moved aside, not lost
    assert (config.data_dir().with_name(os.path.basename(out["aside"])) / "apps" / "mpv" / "app.json").is_file()
    # its chats, settings and key; this computer's own settings kept
    assert engine.conv.title == "Zoom in gThumb" and engine.conv.session == "sess-1"
    assert (config.data_dir() / "restored-sessions" / "-work" / "sess-1.jsonl").is_file()    # into the sandbox when it runs
    assert engine.cfg.settings.theme == "light" and engine.cfg.settings.install_dir == "/other/Apps"
    assert creds.get_secret("provider", "NanoGPT") == "sk-old-computer"


async def test_a_restore_forgets_what_sync_last_agreed_on_with_the_other_computers(env, tmp_path):
    from davibemanager.sync import store
    an_app()
    dest, _ = make(tmp_path)
    store.save_base("b" * 32, {"s": {"digest": "d"}})
    await env[0].backups.restore(dest, PASSWORD)
    assert store.base_of("b" * 32) == {}


async def test_what_a_restore_unpacks_is_in_folders_only_this_user_can_open(env, tmp_path):
    """The data folder and its deliveries/ have no entry of their own in a backup: made on the way to what's in
    them, they took the umask's mode (0755) after a restore."""
    an_app()
    dest, _ = make(tmp_path)
    old = os.umask(0o022)
    try:
        await env[0].backups.restore(dest, PASSWORD)
    finally:
        os.umask(old)
    for d in (config.data_dir(), config.data_dir() / "deliveries", config.data_dir() / "deliveries" / "D1", config.data_dir() / "apps"):
        assert oct(os.stat(d).st_mode & 0o777) == "0o700", d


async def test_a_chat_whose_session_didnt_come_along_starts_a_new_one(env, tmp_path):
    engine, _, _ = env
    engine.conv.chat.append({"kind": "user", "text": "hi", "at": 1})
    engine.conv.session = "sess-9"
    engine._persist()
    backup.write_backup(tmp_path / "b.dvmbackup", PASSWORD, engine.cfg, None)
    await engine.backups.restore(tmp_path / "b.dvmbackup", PASSWORD)
    assert engine.conv.chat[0]["text"] == "hi" and engine.conv.session == ""


async def test_a_wrong_password_changes_nothing(env, tmp_path):
    engine, _, _ = env
    an_app()
    backup.write_backup(tmp_path / "b.dvmbackup", PASSWORD, engine.cfg, None)
    apps.create("mpv", "appimage", "https://github.com/mpv-player/mpv.git")
    with pytest.raises(backup.BackupError, match="password"):
        await engine.backups.restore(tmp_path / "b.dvmbackup", "wrong password!")
    assert apps.load("mpv") and engine.conv is not None
    assert not list(config.data_dir().parent.glob("*.restoring-*"))


async def test_automatic_backups_go_to_the_folder_and_keep_the_newest(env, tmp_path):
    engine, _, _ = env
    s = engine.cfg.settings
    s.backup_dir, s.backup_auto, s.backup_keep = str(tmp_path / "usb"), "week", 2
    told = []
    engine.notify = lambda title, body: told.append(title)
    await engine.backups.tick(now=1e10)
    assert not (tmp_path / "usb").exists()                             # no password saved: nothing
    engine.backups.set_password(PASSWORD)
    await engine.backups.tick(now=1e10)
    assert told == ["Your apps weren't backed up"]                     # the drive isn't plugged in: said once
    await engine.backups.tick(now=1e10 + 1)
    assert told == ["Your apps weren't backed up"]
    (tmp_path / "usb").mkdir()
    made = []
    for _ in range(3):
        engine.backups._save_state(last={"at": 0})
        await engine.backups.tick(now=1e10)
        made.append(engine.backups.state()["last"]["path"])
    assert [f["name"] for f in (await engine.backups.look())] == [os.path.basename(p) for p in reversed(made[1:])]
    await engine.backups.tick(now=engine.backups.state()["last"]["at"] + 3600)
    assert len((await engine.backups.look())) == 2                            # a week: not after an hour


async def test_after_each_change_a_backup_follows(env, tmp_path):
    engine, _, _ = env
    s = engine.cfg.settings
    s.backup_dir, s.backup_auto = str(tmp_path / "b"), "change"
    engine.backups.set_password(PASSWORD)
    (tmp_path / "b").mkdir()
    an_app()
    await engine.backups.tick()
    assert len((await engine.backups.look())) == 1
    last = engine.backups.state()["last"]
    await engine.backups.tick(now=last["at"] + 3600)
    assert len((await engine.backups.look())) == 1                            # nothing changed since
    apps.save(apps.load("gthumb"))                                     # a change after it
    await engine.backups.tick(now=time.time() + 3600)
    assert len((await engine.backups.look())) == 2


def test_the_password_and_the_folder_are_checked(env):
    engine, _, _ = env
    with pytest.raises(UserError, match="at least 10"):
        engine.backups.set_password("short")
    with pytest.raises(UserError, match="inside the app's own data folder"):
        engine.save_settings({"backup_dir": str(config.data_dir() / "x")})
    with pytest.raises(UserError, match="full path"):
        engine.save_settings({"backup_dir": "backups"})
    engine.save_settings({"backup_dir": "~/Backups", "backup_auto": "day", "backup_keep": 3})
    assert engine.backups.view()["folder"].endswith("/Backups") and engine.cfg.settings.backup_auto == "day"


async def test_after_a_restore_no_build_id_is_given_again_that_an_app_or_a_chat_still_names(env, tmp_path):
    """One build of each app is in a backup: the others' ids aren't the apps' any more, and the next
    build's comes after every id still named (else Beta's card, its Export and its next backup were
    Alpha's new build, and an old chat's card showed it)."""
    from davibemanager import delivery
    engine, _, _ = env
    an_app("Alpha", builds=("D1", "D3"), installed="D3")
    an_app("Beta", builds=("D2", "D4"), installed="D2")
    engine.conv.chat.append({"kind": "assistant", "parts": [{"t": "delivery", "id": "D5"}]})   # a build of before
    engine.conv.save()
    backup.write_backup(tmp_path / "b.dvmbackup", PASSWORD, engine.cfg, None)
    await engine.backups.restore(tmp_path / "b.dvmbackup", PASSWORD)
    assert apps.load("beta")["builds"] == ["D2"] and apps.load("alpha")["builds"] == ["D3"]
    assert delivery.next_id(delivery.root_dir()) == "D6"


async def test_a_restore_says_what_couldnt_be_put_in_place_rather_than_fail_half_done(env, tmp_path, memory_keyring, monkeypatch):
    """The key can't go into the keyring (it isn't open on the new computer): the apps, chats and
    settings are the backup's all the same, and the user is told to enter the key again."""
    from davibemanager import creds
    engine, _, _ = env
    an_app()
    backup.write_backup(tmp_path / "b.dvmbackup", PASSWORD, engine.cfg, None)

    def locked(*a, **k):
        raise creds.KeyringUnavailable("the keyring is locked")
    monkeypatch.setattr(creds, "set_secret", locked)
    out = await engine.backups.restore(tmp_path / "b.dvmbackup", PASSWORD)
    assert any("enter it again in Settings" in w for w in out["warnings"]) and apps.load("gthumb")


async def test_nothing_starts_while_a_restore_is_under_way_and_one_that_did_stops_it_before_it_changes_anything(env, tmp_path, monkeypatch):
    from davibemanager.models import UserError
    engine, _, _ = env
    an_app()
    backup.write_backup(tmp_path / "b.dvmbackup", PASSWORD, engine.cfg, None)
    engine.backups.running = {"what": "restore", "since": 0}
    with pytest.raises(UserError, match="Wait for the restore"):
        engine.send("hello")
    with pytest.raises(UserError, match="Wait for the restore"):
        await engine.app_manager.rebuild("gthumb")
    engine.backups.running = None
    settle = backup.settle

    def slow(work, cfg):                      # the assistant got busy while it was unpacked
        engine._starting = {"entry": {"parts": []}, "stop": False, "early": []}
        return settle(work, cfg)
    monkeypatch.setattr(backup, "settle", slow)
    before = apps.load("gthumb")
    with pytest.raises(backup.BackupError, match="started working meanwhile"):
        await engine.backups.restore(tmp_path / "b.dvmbackup", PASSWORD)
    engine._starting = None
    assert apps.load("gthumb") == before and engine.conv is not None


async def test_an_automatic_backup_that_fails_is_told_once_and_not_tried_every_ten_minutes(env, tmp_path, monkeypatch):
    engine, _, _ = env
    an_app()
    told = []
    engine.notify = lambda title, body: told.append(title)
    engine.cfg.settings.backup_dir, engine.cfg.settings.backup_auto = str(tmp_path / "bk"), "day"
    (tmp_path / "bk").mkdir()
    engine.backups.set_password(PASSWORD)
    tries = []

    def full(*a, **k):
        tries.append(1)
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(backup, "write_backup", full)
    import time
    start = time.time()                       # (a failure is stamped with the time it happened)
    for minutes in (0, 10, 20, 70):
        await engine.backups.tick(now=start + minutes * 60)
    assert told == ["Your apps weren't backed up"] and len(tries) == 2        # at once, then an hour later


async def test_a_stopped_sandboxs_chat_sessions_are_kept_from_its_volume(env, tmp_path, monkeypatch):
    """A reset (or a backup) while the sandbox doesn't run, or couldn't start: the assistant's memory of the
    chats is read from the sandbox's home volume as it lies (in Podman's user namespace), not lost."""
    from davibemanager.workspace import podman
    engine, _, _ = env
    engine.workspace = {"state": "failed"}
    engine.conv.session = "s-1"
    engine.conv.save()
    volume = tmp_path / "vol"
    (volume / ".claude/projects/-work").mkdir(parents=True)
    (volume / ".claude/projects/-work/s-1.jsonl").write_text('{"kept": true}\n')
    (volume / ".claude/projects/-work/other.jsonl").write_text("not this chat's\n")
    fake = tmp_path / "bin" / "podman"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text(f'#!/bin/sh\ncase "$1" in volume) echo "{volume}";; unshare) shift; exec "$@";; esac\n')
    fake.chmod(0o755)
    monkeypatch.setattr(podman, "podman", lambda: str(fake))
    monkeypatch.setattr(podman, "run", REAL_RUN)
    kept = await engine.backups.keep_sessions()
    assert kept == {"s-1"}


# --- a backup folder that stops answering (often a USB drive or a network share: the never-freeze rule) ----------

import asyncio
import pathlib
import threading

from davibemanager import folders


def _hang_under(monkeypatch, folder, gate):
    """Every look at `folder` (or in it) from this process waits until `gate` is set, as on a share that has gone."""
    for name in ("iterdir", "is_dir", "is_file", "exists", "stat", "mkdir"):
        real = getattr(pathlib.Path, name)

        def hanging(self, *a, _real=real, **k):
            if str(self).startswith(str(folder)):
                gate.wait(10)
            return _real(self, *a, **k)
        monkeypatch.setattr(pathlib.Path, name, hanging)


async def test_the_windows_state_doesnt_look_in_the_backup_folder(env, tmp_path, monkeypatch):
    """Every redraw listed the backup folder and read three stats of each file there, on the event loop."""
    engine, _, _ = env
    usb = tmp_path / "usb"
    usb.mkdir()
    (usb / "DAVibeManager-backup-20261101-101010.dvmbackup").write_bytes(b"x" * 10)
    engine.cfg.settings.backup_dir = str(usb)
    gate = threading.Event()
    _hang_under(monkeypatch, usb, gate)
    done: dict = {}
    try:
        worker = threading.Thread(target=lambda: done.setdefault("view", engine.backups.view()), daemon=True)
        worker.start()
        worker.join(3)
        assert "view" in done, "the window's state waited on the backup folder"
    finally:
        gate.set()
    found = await engine.backups.look()                 # asked by a Python of its own, which isn't held up
    assert [f["name"] for f in found] == ["DAVibeManager-backup-20261101-101010.dvmbackup"]
    assert engine.backups.view()["found"] == found and engine.backups.view()["unreachable"] is False


async def test_a_backup_folder_that_doesnt_answer_holds_nothing_and_says_so(env, tmp_path, monkeypatch):
    engine, _, _ = env
    slow = tmp_path / "python"
    slow.write_text("#!/bin/sh\nsleep 5\n")                 # the look, stuck on the share
    slow.chmod(0o755)
    monkeypatch.setattr(folders.sys, "executable", str(slow))
    monkeypatch.setattr(folders, "SHARE_SECONDS", 0.3)
    started = time.monotonic()
    assert await engine.backups.look() == []
    assert time.monotonic() - started < 2 and engine.backups.view()["unreachable"] is True
    with pytest.raises(folders.Stalled):
        await folders.make(str(tmp_path / "x"))


async def test_a_backup_to_a_folder_that_stops_answering_is_let_go_and_nothing_of_it_kept(env, tmp_path, monkeypatch):
    """A backup waiting on a share that had gone held the backups' lock, and the window's "Backing up…", for good;
    and the file was put in place whenever the share answered again."""
    engine, _, _ = env
    an_app()
    usb = tmp_path / "usb"
    usb.mkdir()
    engine.cfg.settings.backup_dir = str(usb)
    monkeypatch.setattr(folders, "SHARE_SECONDS", 0.5)
    gate, real = threading.Event(), backup.Sealed._seal

    def stuck(self, data, last):
        gate.wait(10)                                       # the write waits on the share
        return real(self, data, last)
    monkeypatch.setattr(backup.Sealed, "_seal", stuck)
    try:
        started = time.monotonic()
        with pytest.raises(backup.BackupError, match="didn't answer"):
            await asyncio.wait_for(engine.backups.backup(PASSWORD), 5)
        assert time.monotonic() - started < 3
        assert engine.backups.running is None and not engine.backups._lock.locked()
        assert "didn't answer" in engine.backups.state()["error"]["text"]
    finally:
        gate.set()                                          # the share answers again, too late
    await asyncio.sleep(0.5)
    assert list(usb.iterdir()) == []                        # nothing put in place, nothing left behind


async def test_a_restore_from_a_folder_that_stops_answering_is_let_go_and_changes_nothing(env, tmp_path, monkeypatch):
    engine, _, _ = env
    an_app()
    dest, _ = make(tmp_path, engine.cfg)
    before = apps.load("gthumb")
    monkeypatch.setattr(folders, "SHARE_SECONDS", 0.5)
    gate, real = threading.Event(), backup.Opened._read_chunk

    def stuck(self):
        gate.wait(10)
        return real(self)
    monkeypatch.setattr(backup.Opened, "_read_chunk", stuck)
    try:
        for attempt in (engine.backups.peek_async(dest, PASSWORD), engine.backups.restore(dest, PASSWORD)):
            started = time.monotonic()
            with pytest.raises(backup.BackupError, match="didn't answer"):
                await asyncio.wait_for(attempt, 5)
            assert time.monotonic() - started < 3
        assert engine.backups.running is None and not engine.backups._lock.locked()
    finally:
        gate.set()
    await asyncio.sleep(0.5)
    assert apps.load("gthumb") == before and engine.conv is not None
    assert not list(config.data_dir().parent.glob(f"{config.data_dir().name}.restoring-*"))


async def test_a_backup_named_that_isnt_there_says_so(env, tmp_path):
    engine, _, _ = env
    with pytest.raises(backup.BackupError, match="isn't there any more"):
        await engine.backups.peek_async(tmp_path / "DAVibeManager-backup-20261101-101010.dvmbackup", PASSWORD)


async def test_a_folder_chosen_in_settings_isnt_looked_at_on_the_event_loop(env, tmp_path, monkeypatch):
    """Saving Settings asked where the backup folder (and where apps are installed) really is with Path.resolve, on
    the event loop: for good on a share that has gone. It is asked by a Python of its own, with a limit."""
    engine, _, _ = env
    nas = tmp_path / "nas"
    nas.mkdir()
    gate = threading.Event()
    real = pathlib.Path.resolve

    def hanging(self, *a, **k):
        if str(self).startswith(str(nas)):
            gate.wait(10)
        return real(self, *a, **k)
    monkeypatch.setattr(pathlib.Path, "resolve", hanging)
    try:
        started = time.monotonic()
        await engine.save_settings_async({"backup_dir": str(nas / "backups"), "install_dir": str(nas / "Apps")})
        assert time.monotonic() - started < 3 and engine.cfg.settings.backup_dir == str(nas / "backups")
    finally:
        gate.set()
    # a link into the app's own data folder is still found out
    (tmp_path / "sneaky").symlink_to(config.data_dir())
    with pytest.raises(UserError, match="inside the app's own data folder"):
        await engine.save_settings_async({"backup_dir": str(tmp_path / "sneaky" / "b")})
    slow = tmp_path / "python"
    slow.write_text("#!/bin/sh\nsleep 5\n")
    slow.chmod(0o755)
    monkeypatch.setattr(folders.sys, "executable", str(slow))
    monkeypatch.setattr(folders, "SHARE_SECONDS", 0.3)
    with pytest.raises(UserError, match="didn't answer"):
        await engine.save_settings_async({"backup_dir": str(nas / "other")})
    assert engine.cfg.settings.backup_dir == str(nas / "backups")       # nothing saved


async def test_what_kind_a_path_is_is_asked_off_the_loop(tmp_path):
    (tmp_path / "f").write_text("x")
    assert [await folders.kind(str(p)) for p in (tmp_path, tmp_path / "f", tmp_path / "nothing")] == ["folder", "file", ""]


def _python_whose_scandir_fails(tmp_path, err: int):
    """A Python for folders.look whose os.scandir fails with `err`, as a share that answers with an error does."""
    import sys as _sys
    wrapper = tmp_path / f"python-scandir-{err}"
    wrapper.write_text("#!/bin/sh\n"
                       "while [ \"$1\" != \"-c\" ]; do shift; done; shift\n"
                       f"exec {_sys.executable} -I -S -c 'import errno, os, sys\n"
                       "def fail(p):\n"
                       f"    raise OSError({err}, os.strerror({err}), p)\n"
                       "os.scandir = fail\n"
                       "src = sys.argv[1]; sys.argv = sys.argv[1:]\n"
                       "exec(compile(src, \"look\", \"exec\"))' \"$@\"\n")
    wrapper.chmod(0o755)
    return wrapper


async def test_a_backup_folder_that_answers_with_an_io_error_is_unreachable_and_says_why(env, tmp_path, monkeypatch):
    """A share that answered with an input/output error (gvfs once its server had gone: EIO at once) was shown as
    there, holding no backups (Nov 2026)."""
    import errno
    engine, _, _ = env
    share = tmp_path / "share"
    share.mkdir()
    engine.cfg.settings.backup_dir = str(share)
    monkeypatch.setattr(folders.sys, "executable", str(_python_whose_scandir_fails(tmp_path, errno.EIO)))
    assert await engine.backups.look() == []
    view = engine.backups.view()
    assert view["unreachable"] is True and view["unreachable_why"] == "io"
    # a folder that isn't there (a drive not plugged in) is only that: no backups, not an error of the share
    monkeypatch.setattr(folders.sys, "executable", str(_python_whose_scandir_fails(tmp_path, errno.ENOENT)))
    await engine.backups.look()
    view = engine.backups.view()
    assert view["unreachable"] is False and view["unreachable_why"] == ""


@pytest.mark.parametrize("refusal", ["EOPNOTSUPP", "EPERM"])
async def test_a_backup_folder_that_cant_make_it_private_keeps_it_all_the_same_and_says_so(env, tmp_path, monkeypatch, refusal):
    """A desktop's gvfs share refuses fchmod (Operation not supported): a backup there always failed, first with a
    bare "[Errno 95]" (an HTTP 500 to the window, Fedora 44, Nov 2026), then saying nothing was written. A backup is
    encrypted with the user's password (scrypt, AES-256-GCM), so it is kept there, and the user is told it isn't
    readable by them alone; it restores from there."""
    import errno
    engine, _, _ = env
    an_app()
    gvfs = tmp_path / "gvfs-share"
    gvfs.mkdir()
    engine.cfg.settings.backup_dir = str(gvfs)
    real = os.fchmod

    def refused(fd, mode):
        raise OSError(getattr(errno, refusal), os.strerror(getattr(errno, refusal)))
    monkeypatch.setattr(os, "fchmod", refused)
    out = await engine.backups.backup(PASSWORD)
    saved = [p for p in gvfs.iterdir()]
    assert [p.name for p in saved] == [os.path.basename(out["path"])]          # the backup, and no .part left
    assert out["note"] == backup.NOT_PRIVATE and "readable by you alone" in out["note"]
    assert engine.backups.view()["last"]["note"] == backup.NOT_PRIVATE         # Settings says it too
    raw = saved[0].read_bytes()
    assert b"gThumb" not in raw and b"sk-test" not in raw and b"Drag a box" not in raw     # all of it encrypted
    monkeypatch.setattr(os, "fchmod", real)
    # restored from that folder, as from any other
    await engine.backups.look()
    assert [f["name"] for f in engine.backups.view()["found"]] == [saved[0].name]
    assert (await engine.backups.peek_async(saved[0], PASSWORD))["apps"][0]["name"] == "gThumb"
    creds.delete_secret("provider", "Fake")
    restored = await engine.backups.restore(saved[0], PASSWORD)
    assert [a["name"] for a in restored["apps"]] == ["gThumb"] and not restored["warnings"]
    assert creds.get_secret("provider", "Fake") == "sk-test"                   # the API key, back from the share
    # a folder that can: 0600, as before, and nothing to say
    out = await engine.backups.backup(PASSWORD)
    assert (os.stat(out["path"]).st_mode & 0o777) == 0o600 and "note" not in out
    assert "note" not in engine.backups.view()["last"]


async def test_a_folder_that_takes_the_permission_without_making_it_is_said_too(env, tmp_path, monkeypatch):
    """A FAT USB drive takes the chmod and leaves the file as its mount says (0644): the backup was kept, said by
    nothing, readable by everyone on the computer."""
    engine, _, _ = env
    an_app()
    usb = tmp_path / "usb"
    usb.mkdir()
    engine.cfg.settings.backup_dir = str(usb)
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: None)
    was = os.umask(0o022)
    try:
        out = await engine.backups.backup(PASSWORD)
    finally:
        os.umask(was)
    assert (os.stat(out["path"]).st_mode & 0o777) == 0o644 and out["note"] == backup.NOT_PRIVATE


async def test_only_a_refusal_of_the_permission_is_taken_not_any_error(env, tmp_path, monkeypatch):
    """Any other error of the folder at the chmod (an input/output error: a share that dropped) is the folder's: the
    backup fails, and nothing of it is left there."""
    import errno
    engine, _, _ = env
    an_app()
    share = tmp_path / "share"
    share.mkdir()
    engine.cfg.settings.backup_dir = str(share)

    def failed(fd, mode):
        raise OSError(errno.EIO, os.strerror(errno.EIO))
    monkeypatch.setattr(os, "fchmod", failed)
    with pytest.raises(OSError) as e:
        await engine.backups.backup(PASSWORD)
    assert e.value.errno == errno.EIO and list(share.iterdir()) == []
    assert "Input/output error" in engine.backups.state()["error"]["text"]


async def test_what_is_written_unencrypted_is_still_this_users_alone_or_not_written(env, tmp_path, monkeypatch):
    """Only the backup, encrypted, is kept where it can't be made private. A restore unpacks it unencrypted (the API
    key among it): with the permissions refused, it is refused too, and nothing here changes."""
    import errno
    engine, _, _ = env
    an_app()
    share = tmp_path / "share"
    share.mkdir()
    engine.cfg.settings.backup_dir = str(share)
    before = apps.load("gthumb")

    def refused(*a, **k):
        raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP))
    monkeypatch.setattr(os, "fchmod", refused)
    monkeypatch.setattr(os, "chmod", refused)
    out = await engine.backups.backup(PASSWORD)                 # encrypted: kept
    assert out["note"] == backup.NOT_PRIVATE
    with pytest.raises(OSError) as e:
        await engine.backups.restore(pathlib.Path(out["path"]), PASSWORD)
    assert e.value.errno == errno.EOPNOTSUPP
    assert apps.load("gthumb") == before and engine.backups.running is None
    assert not list(config.data_dir().parent.glob(f"{config.data_dir().name}.restoring-*"))      # nothing unpacked kept
