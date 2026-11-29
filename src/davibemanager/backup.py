"""Backups of everything the user has here, to restore on this computer or another, and go on
having and looking after their apps there.

What the app keeps is enough to make every app again without the AI (apps.py: each app's
official source, release, changes and build script), so a backup is small but for the apps
themselves. It holds:
- the settings (config.toml) and the API keys (from the keyring);
- each app's record, and its installed build (else its newest), to install without building;
- the chats, their screenshots, and what came from this computer (outside.json: still never in
  a web search after a restore);
- Claude Code's session files from the sandbox, so old chats go on where they were;
- the pinned AppImage runtime (installing checks a build against it).
Not the sandbox itself: an app's source is made again from its official repository.

The file is encrypted with the user's password: scrypt, then AES-256-GCM in chunks of 1 MiB, each
sealed with the file's header, its number and whether it is the last one, so nothing can be cut
off, reordered or changed unnoticed. Inside is a tar of the above, its manifest first.

Restoring moves what is here aside first (a folder, nothing deleted), keeps this computer's own
settings (where apps are installed, the sandbox's size), and marks the apps as not installed
here: their builds are ready to install.
"""

from __future__ import annotations

import asyncio
import base64
import errno
import io
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import tomli_w

from . import __version__, apps, config, creds, folders
from . import delivery as delivery_mod
from .conversation import Conversation
from .hostenv import host_env
from .llm.secure_http import loads
from .models import UserError
from .sync import store as sync_store
from .workspace import podman

if TYPE_CHECKING:
    from .engine import Engine

MAGIC = b"DVMBACKUP\x00\x01"
FORMAT = 1
CHUNK = 1 << 20
SCRYPT = {"n": 1 << 17, "r": 8, "p": 1}
MIN_PASSWORD = 10
SUFFIX = ".dvmbackup"
NAME = re.compile(r"DAVibeManager-(backup|auto)-\d{8}-\d{6}(-\d{1,3})?\.dvmbackup")
EVERY = {"day": 20 * 3600, "week": 6.5 * 86400}
AUTO = ("off", "day", "week", "change")
SESSIONS = "/home/agent/.claude/projects"
# a backup uploaded to restore: at most this big, and never filling the disk to its last GB
MAX_UPLOAD = 64 << 30
KEEP_FREE = 1 << 30
# this computer's own settings: kept when a backup from another one is restored
OWN_SETTINGS = ("install_dir", "app_home", "container_memory", "container_cpus", "container_pids", "ui_mode",
                "window_width", "window_height", "backup_dir", "backup_auto", "backup_keep")
# what of the data folder goes in (besides each app's kept builds)
DATA = ("apps", "conversations", "screens", "outside.json", "runtime-x86_64")
RETRY_AFTER = 3600                  # an automatic backup that failed is tried again after this long
MAX_SESSIONS = 2 << 30              # the chats' sessions read from a stopped sandbox, at most


class BackupError(UserError):
    pass


class _NotOpened(BackupError):
    """A chunk the password doesn't open (or that was changed)."""


# ---------------------------------------------------------------- the encrypted file


def _key(password: str, salt: bytes, kdf: dict) -> bytes:
    return Scrypt(salt=salt, length=32, n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(password.encode())


def _aad(header: bytes, n: int, last: bool) -> bytes:
    return header + n.to_bytes(8, "big") + (b"\x01" if last else b"\x00")


class Sealed(io.RawIOBase):
    """Writes the backup file: what is written to it is encrypted, chunk by chunk."""

    def __init__(self, f: BinaryIO, password: str, info: dict, progress: folders.Progress | None = None):
        self.f, self.salt, self.prefix = f, secrets.token_bytes(16), secrets.token_bytes(4)
        self.progress = progress                # told of each piece written (folders.on_a_thread)
        self.header = json.dumps({"format": FORMAT, "kdf": "scrypt", **SCRYPT,
                                  "salt": base64.b64encode(self.salt).decode(), "nonce": base64.b64encode(self.prefix).decode(),
                                  "chunk": CHUNK, **info}, sort_keys=True).encode()
        self.aes = AESGCM(_key(password, self.salt, SCRYPT))
        self.buf, self.n, self.done = bytearray(), 0, False
        f.write(MAGIC + len(self.header).to_bytes(4, "big") + self.header)

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        if self.progress is not None:
            self.progress.beat()
        self.buf += b
        while len(self.buf) > CHUNK:            # one is always held back: the last is sealed as the last
            self._seal(bytes(self.buf[:CHUNK]), False)
            del self.buf[:CHUNK]
        return len(b)

    def _seal(self, data: bytes, last: bool) -> None:
        ct = self.aes.encrypt(self.prefix + self.n.to_bytes(8, "big"), data, _aad(self.header, self.n, last))
        self.f.write(len(ct).to_bytes(4, "big") + ct)
        self.n += 1
        if self.progress is not None:
            self.progress.beat()

    def close(self) -> None:
        if not self.done:
            self.done = True
            self._seal(bytes(self.buf), True)
            self.buf.clear()
        super().close()


def read_header(f: BinaryIO) -> tuple[bytes, dict]:
    if f.read(len(MAGIC)) != MAGIC:
        raise BackupError("That isn't a DA Vibe Manager backup.")
    size = int.from_bytes(f.read(4), "big")
    if not 0 < size < 65536:
        raise BackupError("That backup is damaged.")
    header = f.read(size)
    try:
        info = loads(header)                # nested no deeper than 200 levels (llm/secure_http.loads)
    except ValueError:
        raise BackupError("That backup is damaged.") from None
    if not isinstance(info, dict) or info.get("format") != FORMAT or info.get("kdf") != "scrypt":
        raise BackupError("That backup was made by a newer DA Vibe Manager: update this one first.")
    # the key's cost is the file's to say, so it is bounded: a made-up file must not take all the
    # memory (128·n·r bytes) or hours; ours is n 2^17, r 8, p 1
    n, r, p = info.get("n"), info.get("r"), info.get("p")
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (n, r, p)) \
            or not (2 <= n <= 1 << 20 and n & (n - 1) == 0 and 1 <= r <= 16 and 1 <= p <= 4 and n * r * 128 <= 1 << 30):
        raise BackupError("That backup is damaged.")
    try:
        salt, nonce = base64.b64decode(info.get("salt", ""), validate=True), base64.b64decode(info.get("nonce", ""), validate=True)
    except (ValueError, TypeError):
        raise BackupError("That backup is damaged.") from None
    if len(salt) < 16 or len(nonce) != 4:
        raise BackupError("That backup is damaged.")
    return header, info


class Opened(io.RawIOBase):
    """Reads the backup file: decrypts it chunk by chunk, checking each, and that none is missing."""

    def __init__(self, f: BinaryIO, password: str, progress: folders.Progress | None = None):
        self.f = f
        self.progress = progress                # told of each piece read (folders.on_a_thread)
        self.header, self.info = read_header(f)
        self.aes = AESGCM(_key(password, base64.b64decode(self.info["salt"]), self.info))
        self.prefix = base64.b64decode(self.info["nonce"])
        self.n, self.buf, self.pos, self.ended = 0, b"", 0, False
        self.next = self._read_chunk()
        try:
            self._fill()
        except _NotOpened:
            # the first chunk is what the password is known by; until Nov 2026 a backup cut short within its
            # second (one over 1 MB, copied off a drive pulled out too soon) said the password was wrong too
            raise BackupError("That password doesn't open this backup.") from None

    def _read_chunk(self) -> bytes | None:
        if self.progress is not None:
            self.progress.beat()
        size = self.f.read(4)
        if not size:
            return None
        n = int.from_bytes(size, "big")
        if n > CHUNK + 64:
            raise BackupError("That backup is damaged.")
        data = self.f.read(n)
        if len(data) != n:
            raise BackupError("That backup is cut short.")
        return data

    def _fill(self) -> None:
        if self.ended:
            return
        if self.next is None:
            raise BackupError("That backup is cut short.")
        ct = self.next
        try:
            self.next = self._read_chunk()
        except BackupError:
            # cut short, or damaged, after this chunk: what this one says of the password is said first
            try:
                self.aes.decrypt(self.prefix + self.n.to_bytes(8, "big"), ct, _aad(self.header, self.n, False))
            except InvalidTag:
                raise _NotOpened("That backup is damaged, or was changed.") from None
            raise
        last = self.next is None
        try:
            self.buf = self.buf[self.pos:] + self.aes.decrypt(self.prefix + self.n.to_bytes(8, "big"), ct,
                                                              _aad(self.header, self.n, last))
            self.pos = 0
        except InvalidTag:
            raise _NotOpened("That backup is damaged, or was changed.") from None
        self.n += 1
        self.ended = last

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        while self.pos >= len(self.buf) and not self.ended:
            self._fill()
        n = min(len(b), len(self.buf) - self.pos)
        b[:n] = self.buf[self.pos:self.pos + n]
        self.pos += n
        return n


# ---------------------------------------------------------------- what goes in, and where it goes back


def kept_builds(all_apps: list[dict]) -> list[str]:
    """Each app's build to keep: the installed one, else its newest."""
    out = []
    for a in all_apps:
        did = (a.get("installed") or {}).get("build") or (a.get("builds") or [""])[-1]
        if did and (delivery_mod.root_dir() / did / "delivery.json").is_file():
            out.append(did)
    return out


def _add_tree(tar: tarfile.TarFile, src: Path, arc: str) -> None:
    if src.is_symlink() or not src.exists():
        return
    if src.is_file():
        tar.add(src, arc, recursive=False)
        return
    tar.add(src, arc, recursive=False)
    for p in sorted(src.iterdir()):
        _add_tree(tar, p, f"{arc}/{p.name}")


def write_backup(dest: Path, password: str, cfg: config.Config, sessions: Path | None,
                 progress: folders.Progress | None = None) -> tuple[dict, bool]:
    """The backup file at dest (written whole, then put in place). Returns its manifest, and whether the file is
    readable by this user alone (_made_private). `progress` is told of each piece written, and once it was let go
    (folders.on_a_thread: the folder stopped answering) the file isn't put in place."""
    data = config.data_dir()
    all_apps = apps.list_all()
    builds = kept_builds(all_apps)
    keys = {}
    for p in cfg.providers:
        try:
            if (key := creds.get_secret("provider", p.name)):
                keys[p.name] = key
        except creds.KeyringUnavailable as e:
            raise BackupError(f"Your keyring is locked, so the API key can't go in the backup: {e}") from None
    manifest = {"format": FORMAT, "app_version": __version__, "created": time.time(),
                "apps": [{"id": a["id"], "name": a["name"], "version": (a.get("installed") or {}).get("version", ""),
                          "changes": [c["title"] for c in a.get("changes", [])]} for a in all_apps],
                "builds": builds, "chats": len(Conversation.list_all()), "keys": sorted(keys),
                "sessions": bool(sessions)}
    part = dest.with_name(dest.name + ".part")
    try:
        with open(part, "wb") as f:
            private = _made_private(f)          # before a byte of it is written
            sealed = Sealed(f, password, {"created": manifest["created"], "app_version": __version__}, progress)
            with tarfile.open(fileobj=sealed, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                def blob(name: str, text: bytes) -> None:
                    ti = tarfile.TarInfo(name)
                    ti.size, ti.mtime, ti.mode = len(text), int(time.time()), 0o600
                    tar.addfile(ti, io.BytesIO(text))
                blob("manifest.json", json.dumps(manifest, indent=1).encode())
                blob("secrets.json", json.dumps({"providers": keys}).encode())
                blob("config/config.toml", tomli_w.dumps(cfg.to_dict()).encode())      # the settings as they are now
                for name in DATA:
                    _add_tree(tar, data / name, f"data/{name}")
                for did in builds:
                    _add_tree(tar, delivery_mod.root_dir() / did, f"data/deliveries/{did}")
                if sessions:
                    _add_tree(tar, sessions, "sessions")
            sealed.close()
        if progress is not None:
            progress.beat()                     # (let go meanwhile: never put in place)
        part.replace(dest)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return manifest, private


# what a folder that can't make a file readable by its owner alone answers fchmod with (a desktop's gvfs share:
# Operation not supported; EPERM where it isn't allowed to): any other error is the folder's, and fails the backup
REFUSED = frozenset({errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP})
# said where a backup was saved that couldn't be made readable by the user alone
NOT_PRIVATE = ("This folder doesn't let DA Vibe Manager make the backup readable by you alone, so others who can open "
               "the folder can copy it. It's locked with your password: nobody can open it without that.")


def _made_private(f: BinaryIO) -> bool:
    """The backup's file made readable by this user alone (0600), wherever the folder allows it: whether it is. A
    folder that refuses (REFUSED), or takes the change without making it (a FAT USB drive), keeps it all the same: a
    backup is encrypted, from the first byte after its header, with a key of at least MIN_PASSWORD characters
    stretched by scrypt (n 2^17), and is safe to keep where others can read it. Until Nov 2026 a backup into a gvfs
    share always failed ("[Errno 95] Operation not supported"). Only the backup: what the app writes unencrypted (its
    own files: config.write_private; what a restore unpacks: read_backup) is made this user's alone as before, and a
    refusal there fails it."""
    try:
        os.fchmod(f.fileno(), 0o600)
    except OSError as e:
        if e.errno not in REFUSED:
            raise
        return False
    return stat.S_IMODE(os.fstat(f.fileno()).st_mode) & 0o077 == 0


def _safe(member: tarfile.TarInfo) -> str | None:
    """Where a member of the backup goes, or None for anything that isn't a plain file or folder
    inside the backup's own layout."""
    p = PurePosixPath(member.name)
    if p.is_absolute() or ".." in p.parts or not p.parts or not (member.isfile() or member.isdir()):
        return None
    if p.parts[0] not in ("manifest.json", "secrets.json", "config", "data", "sessions"):
        return None
    return str(p)


def read_backup(path: Path, password: str, into: Path | None = None, progress: folders.Progress | None = None) -> dict:
    """The backup's manifest (checked with the password); with `into`, everything in it unpacked
    there, plainly: only files and folders, only where the backup's layout has them. `progress` is told of
    each piece read (folders.on_a_thread)."""
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        raise BackupError("That backup isn't there any more.") from None
    with f:
        opened = Opened(f, password, progress)
        with tarfile.open(fileobj=opened, mode="r|") as tar:
            manifest = None
            for m in tar:
                where = _safe(m)
                if where is None:
                    continue
                if where == "manifest.json":
                    manifest = _backup_json(tar.extractfile(m).read())
                    if into is None:
                        return manifest
                    continue
                if into is None:
                    continue
                target = into / where
                # each folder this user's alone, those made on the way to it too: mkdir's mode is for the last one
                # it makes, and until Nov 2026 the data folder and its deliveries/ (which have no entry of their
                # own in a backup) took the umask's, 0755, after every restore
                if m.isdir():
                    config.private_folder(target)
                    continue
                config.private_folder(target.parent)
                with open(target, "wb") as out:
                    shutil.copyfileobj(tar.extractfile(m), out)
                os.chmod(target, (m.mode & 0o755) | 0o600)
            if manifest is None:
                raise BackupError("That backup has no manifest: it is damaged.")
            return manifest


def _backup_json(data: bytes):
    """JSON a backup holds, as JSON from outside is read (llm/secure_http.loads: nested no deeper than 200
    levels): a backup is a file from wherever it was kept. One that can't be read says the backup is
    damaged, never a ValueError or a RecursionError from the middle of a restore."""
    try:
        found = loads(data)
    except ValueError:
        raise BackupError("That backup is damaged: part of it can't be read.") from None
    if not isinstance(found, dict):
        raise BackupError("That backup is damaged: part of it isn't what it should be.")
    return found


def settle(unpacked: Path, current: config.Config) -> tuple[config.Config, dict]:
    """The unpacked backup made right for this computer: settings with this computer's own kept,
    apps not installed here (their kept builds ready to install), chats without sessions that
    didn't come along. Returns (the settings, the keys)."""
    data = unpacked / "data"
    cfg = config.load(unpacked / "config" / "config.toml") if (unpacked / "config" / "config.toml").is_file() else config.Config()
    for key in OWN_SETTINGS:
        setattr(cfg.settings, key, getattr(current.settings, key))
    for meta_path in (data / "deliveries").glob("D*/delivery.json"):
        meta = _backup_json(meta_path.read_bytes())
        if meta.get("status") in ("installed", "replaced"):
            meta["status"] = "new"
        for k in ("installed_to", "installed_via", "installed_at", "installed_files", "backups", "removed", "tried"):
            meta.pop(k, None)
        config.write_private(meta_path, json.dumps(meta, indent=1, ensure_ascii=False))
    restored = {p.parent.name for p in (data / "deliveries").glob("D*/delivery.json")}
    named: set[str] = set(restored)             # every build id that means something, here or in a chat
    for app_path in (data / "apps").glob("*/app.json"):
        a = _backup_json(app_path.read_bytes())
        was = a.get("installed") or {}
        u = a.get("update") or {}
        named |= {*a.get("builds", []), was.get("build", ""), (a.get("previous") or {}).get("build", ""), u.get("build", "")}
        # only the builds that came along are its own here (one of each app's is in a backup)
        a.update(installed=None, previous=None, restored={"version": was.get("version", ""), "at": time.time()},
                 builds=[d for d in a.get("builds", []) if d in restored])
        if u.get("build") and u["build"] not in restored:
            a["update"] = {k: v for k, v in u.items() if k != "build"} | ({"status": "available"} if u.get("status") == "built" else {})
        config.write_private(app_path, json.dumps(a, indent=1, ensure_ascii=False))
    have = {p.stem for p in (unpacked / "sessions").rglob("*.jsonl")} if (unpacked / "sessions").is_dir() else set()
    for state in (data / "conversations").glob("*/state.json"):
        s = _backup_json(state.read_bytes())
        named |= {p.get("id", "") for e in s.get("chat", []) for p in e.get("parts", []) if p.get("t") == "delivery"}
        if s.get("session") and s["session"] not in have:
            s["session"] = ""                   # the assistant starts it afresh; the chat is all there
            config.write_private(state, json.dumps(s, ensure_ascii=False))
    # the next build's id comes after all of them: one given again would be another app's build where an
    # app or a chat names the one it had (its card, its latest build, Export AppImage)
    highest = max((int(d[1:]) for d in named if re.fullmatch(r"D\d{1,9}", d or "")), default=0)
    (data / "deliveries").mkdir(parents=True, exist_ok=True)
    config.write_private(data / "deliveries" / delivery_mod.LAST_ID, str(highest))
    keys = _backup_json((unpacked / "secrets.json").read_bytes()) if (unpacked / "secrets.json").is_file() else {}
    return cfg, keys.get("providers") or {}


# ---------------------------------------------------------------- the app's side of it


# what was found in the backup folder is looked for again, by the window's state, once it is this old
FOUND_SECONDS = 30.0


class Backups:
    """The backups' side of the app. Its folder is often a USB drive or a network share, and nothing is asked of it
    on the event loop (folders.py): what is in it is looked at by a Python of its own and kept (`found`, for the
    window's every redraw), and a backup is written, or read to restore, on a thread of its own that is let go once
    the folder hasn't answered for folders.SHARE_SECONDS. Until Nov 2026 every redraw listed the folder and read
    three stats of each file on the loop, as did each automatic backup's look, its pruning, a restore's check that
    the file was there and the Open the folder button; and a backup or restore waiting on a share that had gone held
    the backups' lock, and the window's "Backing up…", for good."""

    def __init__(self, engine: "Engine"):
        self.e = engine
        self.running: dict | None = None        # {"what": "backup" | "restore", "since"}
        self._lock = asyncio.Lock()
        self._placing = asyncio.Lock()          # sessions put back into the sandbox, once at a time
        self._found: list[dict] = []            # what the folder held when last looked at (newest first)
        self._found_at: tuple[float, str] | None = None     # when, and which folder
        self._unreachable = False               # the folder didn't answer at the last look
        self._why = ""                          # how: "timeout" (didn't answer) or "io" (an input/output error)
        self._looking: asyncio.Task | None = None

    @staticmethod
    def state_path() -> Path:
        return config.data_dir() / "backups.json"

    def state(self) -> dict:
        try:
            return json.loads(self.state_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_state(self, **changes) -> None:
        st = {**self.state(), **changes}
        p = self.state_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        config.write_private(p, json.dumps(st))

    def folder(self) -> Path:
        return Path(os.path.expanduser(self.e.cfg.settings.backup_dir or "~/DA Vibe Manager backups"))

    def has_password(self) -> bool:
        try:
            return bool(creds.get_secret("backup", "password"))
        except creds.KeyringUnavailable:
            return False

    def set_password(self, password: str | None) -> None:
        if password:
            check_password(password)
            try:
                creds.set_secret("backup", "password", password)
            except creds.KeyringUnavailable as e:
                raise BackupError(f"{e}. The backups' password is kept only there: unlock your keyring "
                                  "(GNOME Keyring or KWallet) and try again.") from None
        else:
            try:
                creds.delete_secret("backup", "password")
            except creds.KeyringUnavailable as e:
                raise BackupError(f"{e}. Unlock your keyring (GNOME Keyring or KWallet) and try again.") from None
        self.changed()

    def found(self) -> list[dict]:
        """The backups in the backup folder, newest first, as they were when last looked at (look): never asked of
        the folder here. Looked at again in the background once FOUND_SECONDS old, or another folder."""
        folder = str(self.folder())
        stale = self._found_at is None or self._found_at[1] != folder or time.monotonic() - self._found_at[0] > FOUND_SECONDS
        if stale and (self._looking is None or self._looking.done()):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                pass                            # (no loop: nothing to look with)
            else:
                self._looking = self.e._spawn(self.look(tell=True))
        return self._found if self._found_at and self._found_at[1] == folder else []

    async def look(self, tell: bool = False) -> list[dict]:
        """What the backup folder holds, asked by a Python of its own (folders.look): a folder that hasn't answered
        within folders.SHARE_SECONDS holds nothing that can be had, and nor does one that answered with an input/output
        error (a share that dropped, a failing drive: until Nov 2026 shown as there, holding no backups). `tell`: the
        window told when it changed."""
        folder = str(self.folder())
        found = await folders.look(folders.LIST, folder, NAME.pattern)
        why = "timeout" if not isinstance(found, dict) else "io" if found.get("io") else ""
        unreachable = bool(why)
        files = sorted((f for f in (found or {}).get("files", []) if isinstance(f, list) and len(f) == 3
                        and isinstance(f[0], str) and NAME.fullmatch(f[0])),
                       key=lambda f: (f[2], f[0]), reverse=True) if not unreachable else []
        now = [{"name": n, "size": size, "at": at, "auto": "-auto-" in n} for n, size, at in files[:30]]
        changed = (now, unreachable, why) != (self._found, self._unreachable, self._why)
        self._found, self._unreachable, self._why, self._found_at = now, unreachable, why, (time.monotonic(), folder)
        if tell and changed:
            self.changed()
        return now

    def view(self) -> dict:
        s = self.e.cfg.settings
        found = self.found()
        return {"folder": str(self.folder()), "auto": s.backup_auto, "keep": s.backup_keep, "has_password": self.has_password(),
                "running": self.running, **{k: v for k, v in self.state().items() if k in ("last", "error")},
                "found": found, "unreachable": self._unreachable, "unreachable_why": self._why}

    def changed(self) -> None:
        self.e.emit("backups", backups=self.view())

    async def _sessions(self, into: Path) -> Path | None:
        """The chats' Claude Code sessions, copied out of the sandbox: from the running sandbox, else from
        its home volume as it lies (_sessions_kept), so that a reset or a backup of a stopped sandbox (one
        that couldn't start, too) keeps the assistant's memory of the chats."""
        ids = sorted({c.session for c in map(_load, Conversation.list_all()) if c and c.session})
        if not ids:
            return None
        if self.e.workspace.get("state") != "running":
            try:
                return await self._sessions_kept(into, ids)
            except (OSError, ValueError, tarfile.TarError, podman.PodmanError, asyncio.TimeoutError):
                return None
        rc, out = await podman.exec_agent(self.e.sandbox, ["sh", "-c", 'cd "$0" 2>/dev/null && for s in "$@"; do '
                                                            'find . -maxdepth 2 -name "$s.jsonl" -type f; done', SESSIONS, *ids],
                                          timeout=60)
        rels = [r[2:] for r in out.split() if rc == 0 and re.fullmatch(r"\./[\w.-]+/[\w-]+\.jsonl", r)]
        for rel in rels:
            (into / rel).parent.mkdir(parents=True, exist_ok=True)
            try:
                await podman.copy_out(self.e.sandbox, f"{SESSIONS}/{rel}", into / rel)
            except podman.PodmanError:
                pass
        return into if rels else None

    async def _sessions_kept(self, into: Path, ids: list[str]) -> Path | None:
        """These sessions read from the sandbox's home volume while the sandbox doesn't run: its files are the
        container's users', so they're read inside Podman's user namespace (podman unshare), as a tar."""
        vol = podman.volume_names(self.e.sandbox)[1]
        rc, out = await podman.run([podman.podman(), "volume", "inspect", "--format", "{{.Mountpoint}}", vol], timeout=30)
        mount = out.strip().splitlines()[-1] if rc == 0 and out.strip() else ""
        if not mount.startswith("/"):
            return None
        script = ('cd "$1/.claude/projects" 2>/dev/null || exit 0; shift; '
                  'for s in "$@"; do find . -maxdepth 2 -name "$s.jsonl" -type f; done | tar -cf - -T - 2>/dev/null')
        proc = await asyncio.create_subprocess_exec(
            podman.podman(), "unshare", "sh", "-c", script, "sh", mount, *ids,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            env=host_env())
        try:
            data, _ = await asyncio.wait_for(proc.communicate(), 300)
        except asyncio.TimeoutError:
            proc.kill()
            raise
        if not data:
            return None
        found = 0
        with tarfile.open(fileobj=io.BytesIO(data[:MAX_SESSIONS])) as tar:
            for m in tar.getmembers():
                name = m.name.removeprefix("./")
                if m.isfile() and re.fullmatch(r"[\w.-]+/[\w-]+\.jsonl", name) and m.size <= MAX_SESSIONS:
                    (into / name).parent.mkdir(parents=True, exist_ok=True)
                    (into / name).write_bytes(tar.extractfile(m).read())
                    found += 1
        return into if found else None

    async def backup(self, password: str | None = None, auto: bool = False) -> dict:
        """A backup in the backup folder, with the password given (or saved). Returns what's in it."""
        if password is None:
            try:
                password = creds.get_secret("backup", "password") or ""
            except creds.KeyringUnavailable as e:
                raise BackupError(f"Your keyring is locked, so the backup's password can't be read: {e}") from None
            if not password:
                raise BackupError("Choose a password for your backups first.")
        check_password(password)
        if self._lock.locked():
            raise BackupError("A backup or a restore is under way already.")
        async with self._lock:
            self.running = {"what": "backup", "since": time.time()}
            self.changed()
            try:
                folder = self.folder()
                with tempfile.TemporaryDirectory(prefix="dvm-sessions-") as tmp:
                    sessions = await self._sessions(Path(tmp))
                    # the folder looked at, the file written and put in place, the oldest automatic ones pruned:
                    # on a thread of its own, let go once the folder hasn't answered for folders.SHARE_SECONDS
                    try:
                        dest, manifest, size, private = await folders.on_a_thread(
                            _write_into, folder, auto, password, self.e.cfg, sessions,
                            max(1, int(self.e.cfg.settings.backup_keep or 5)), what=f"The backup folder {folder}")
                    except folders.Stalled as stalled:
                        raise BackupError(str(stalled)) from None
                last = {"at": time.time(), "path": str(dest), "size": size, "auto": auto,
                        "apps": len(manifest["apps"]), "marker": self.marker(),
                        **({} if private else {"note": NOT_PRIVATE})}       # (the window says it)
                self._save_state(last=last, error=None)
                self.e.log("backup", path=str(dest), size=last["size"], apps=last["apps"], auto=auto)
                return {**last, "manifest": manifest}
            except Exception as e:
                was = self.state().get("error") or {}
                self._save_state(error={"at": time.time(), "text": str(e)[-400:], "auto": auto,
                                        **({"told": True} if was.get("told") and was.get("text") == str(e)[-400:] else {})})
                raise
            finally:
                self.running = None
                self.changed()
                self._found_at = None           # what the folder holds now is looked at again

    @staticmethod
    def marker() -> float:
        """When the user's apps last changed (a new app, change or build)."""
        return max((a.get("updated", 0) for a in apps.list_all()), default=0)

    def due(self, now: float) -> bool:
        s = self.e.cfg.settings
        if s.backup_auto not in EVERY and s.backup_auto != "change":
            return False
        last = (self.state().get("last") or {})
        if s.backup_auto == "change":
            return self.marker() > last.get("marker", 0) and now - last.get("at", 0) > 600
        return now - last.get("at", 0) > EVERY[s.backup_auto]

    async def tick(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if not self.due(now) or self._lock.locked() or self.e.app_manager.building or self.e.busy:
            return
        if not self.has_password():
            return
        err = self.state().get("error") or {}
        if err.get("auto") and now - err.get("at", 0) < RETRY_AFTER:
            return                              # it failed lately (a full drive): not again every ten minutes
        try:
            await self.backup(auto=True)
        except Exception as e:  # noqa: BLE001 - any reason (a full drive is an OSError): told once
            err = self.state().get("error") or {}
            if not err.get("told"):
                self.e.notify("Your apps weren't backed up", str(e) or type(e).__name__)
                self._save_state(error={**err, "told": True})

    async def watch(self) -> None:
        await asyncio.sleep(180)
        while True:
            try:
                await self.tick()
            except Exception as e:  # noqa: BLE001 - tried again at the next tick
                self.e.log("backup_tick_failed", error=str(e))
            await asyncio.sleep(600)

    # ---------------------------------------------------------------- restoring

    def peek(self, path: Path, password: str) -> dict:
        """What a backup holds, checked with its password, without changing anything."""
        return read_backup(path, password)

    async def peek_async(self, path: Path, password: str) -> dict:
        """peek, on a thread of its own let go once the backup's folder hasn't answered for folders.SHARE_SECONDS."""
        try:
            return await folders.on_a_thread(lambda progress: read_backup(path, password, progress=progress),
                                             what=f"The backup's folder {path.parent}")
        except folders.Stalled as stalled:
            raise BackupError(str(stalled)) from None

    async def restore(self, path: Path, password: str) -> dict:
        """Everything in the backup, in place of what is here (which is moved aside, not deleted)."""
        e = self.e
        if e.busy:
            raise BackupError("Wait for the assistant to finish (or stop it) first.")
        if e.app_manager.building:
            raise BackupError("Wait for the app that's being built to finish first.")
        if self._lock.locked():
            raise BackupError("A backup or a restore is under way already.")
        async with self._lock:
            self.running = {"what": "restore", "since": time.time()}
            self.changed()
            data = config.data_dir()
            work = data.with_name(f"{data.name}.restoring-{secrets.token_hex(4)}")
            aside, warnings, removed = "", [], False
            try:
                # on a thread of its own, let go once the backup's folder hasn't answered for folders.SHARE_SECONDS
                try:
                    manifest = await folders.on_a_thread(_unpack, path, password, work,
                                                         what=f"The backup's folder {path.parent}")
                except folders.Stalled as stalled:
                    raise BackupError(str(stalled)) from None
                cfg, keys = await asyncio.to_thread(settle, work, e.cfg)
                # unpacking took a while: nothing may have started meanwhile (it would be cut off, its
                # data swapped from under it)
                if e.busy:
                    raise BackupError("The assistant started working meanwhile: wait for it to finish (or stop it), "
                                      "then restore again.")
                if e.app_manager.building:
                    raise BackupError("An app started being built meanwhile: wait for it to finish, then restore again.")
                removed = e._removed_marker().exists()      # the user removed the sandbox: it stays removed
                await e._close_builder()
                e._persist()
                e.conv = None                    # nothing of the chat open now is written after this
                if data.exists():
                    aside = str(data.with_name(f"{data.name}.before-restore-{time.strftime('%Y%m%d-%H%M%S')}"))
                    data.rename(aside)
                try:
                    (work / "data").rename(data)
                except OSError:
                    if aside:
                        Path(aside).rename(data)     # what was here, back as it was
                    aside = ""
                    raise
                # from here on the apps and chats are the backup's: what goes wrong is said, never left half done
                try:
                    # What sync remembers of each other computer (never in a backup) is of the apps that were
                    # here. Kept, the backup's older apps read as changed here since, and those made since the
                    # backup as removed here: the other computers took the old ones, and asked to remove the rest
                    sync_store.forget_bases()
                    if aside and (config.config_dir() / "config.toml").is_file():
                        shutil.copy2(config.config_dir() / "config.toml", Path(aside) / "config.toml")
                    if removed:
                        e._removed_marker().touch()
                    if (work / "sessions").is_dir():
                        shutil.move(str(work / "sessions"), str(data / "restored-sessions"))
                except OSError as err:
                    warnings.append(f"The chats' memory couldn't be put in place ({err}): they start afresh.")
                e.cfg.providers, e.cfg.settings = cfg.providers, cfg.settings     # in place: the app holds e.cfg
                # an address's password the backup had (written into the address, as typed) goes to the keyring
                config.take_passwords(e.cfg)
                try:
                    e._save_config(e.cfg)
                except OSError as err:
                    warnings.append(f"The settings couldn't be saved ({err}): check them in Settings.")
                for name, key in keys.items():
                    try:
                        creds.set_secret("provider", name, key)
                    except Exception as err:  # noqa: BLE001 - a keyring locked or missing: said, the rest stands
                        warnings.append(f"The API key couldn't be put in your keyring ({err}): enter it again in Settings.")
            finally:
                shutil.rmtree(work, ignore_errors=True)
                self.running = None
                if e.conv is None:
                    chats = Conversation.list_all()
                    e._open(Conversation.load(chats[0]["id"]) if chats else Conversation.create())
                    e._load_outside()
                self.changed()
            await self.place_sessions()
            e.log("restored", path=str(path), apps=len(manifest.get("apps", [])), aside=aside)
            e._changed()
            e.app_manager.changed()
            if e.ready and e.workspace.get("state") not in ("running", "removed") and not removed:
                e.start_workspace()
            return {"apps": manifest.get("apps", []), "chats": manifest.get("chats", 0), "aside": aside,
                    "created": manifest.get("created"), "sessions": manifest.get("sessions", False), "warnings": warnings}

    async def place_sessions(self) -> None:
        """Chats' Claude Code sessions kept outside the sandbox (from a backup restored, or across a reset
        of the sandbox) put back into it: when it runs, else when it starts."""
        async with self._placing:
            src = config.data_dir() / "restored-sessions"
            if not src.is_dir() or self.e.workspace.get("state") != "running":
                return
            for f in sorted(src.rglob("*.jsonl")):
                await podman.put_file(self.e.sandbox, f"{SESSIONS}/{f.relative_to(src).as_posix()}", f.read_bytes())
            shutil.rmtree(src, ignore_errors=True)
        await self.e.app_manager.sync()

    async def keep_sessions(self) -> set[str]:
        """The chats' sessions copied out of the running sandbox, to be put back (place_sessions) once it
        starts again: the ids kept."""
        keep = config.data_dir() / "restored-sessions"
        keep.mkdir(parents=True, exist_ok=True, mode=0o700)
        await self._sessions(keep)
        return {p.stem for p in keep.rglob("*.jsonl")}


def _write_into(folder: Path, auto: bool, password: str, cfg: config.Config, sessions: Path | None, keep: int,
                progress: folders.Progress) -> tuple[Path, dict, int, bool]:
    """A backup made in `folder` (Backups.backup, on a thread of its own): (the file, its manifest, its size, whether
    it is readable by this user alone). The oldest automatic ones past `keep` are deleted after an automatic one."""
    if not folder.is_dir():
        if auto:
            raise BackupError(f"The backup folder {folder} isn't there (a drive that isn't plugged in?).")
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    progress.beat()
    stem = f"DAVibeManager-{'auto' if auto else 'backup'}-{time.strftime('%Y%m%d-%H%M%S')}"
    dest, n = folder / f"{stem}{SUFFIX}", 2
    while dest.exists() and n < 1000:       # two in the same second
        dest, n = folder / f"{stem}-{n}{SUFFIX}", n + 1
    progress.beat()
    manifest, private = write_backup(dest, password, cfg, sessions, progress)
    size = dest.stat().st_size
    progress.beat()
    if auto:
        autos = sorted((p for p in folder.iterdir() if NAME.fullmatch(p.name) and "-auto-" in p.name),
                       key=lambda p: (p.stat().st_mtime, p.name))
        for p in autos[:-keep]:
            progress.beat()
            p.unlink(missing_ok=True)
    return dest, manifest, size, private


def _unpack(path: Path, password: str, work: Path, progress: folders.Progress) -> dict:
    """read_backup into `work` (Backups.restore, on a thread of its own); let go, it takes what it unpacked away."""
    try:
        return read_backup(path, password, work, progress)
    except folders.LetGo:
        shutil.rmtree(work, ignore_errors=True)
        raise


def check_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD:
        raise BackupError(f"The password needs at least {MIN_PASSWORD} characters. A few words you'll remember are best.")


def _load(c: dict) -> Conversation | None:
    try:
        return Conversation.load(c["id"])
    except FileNotFoundError:
        return None
