"""The folders the user chooses for the app's files (the backups' folder, often a USB drive or a network share;
where apps are installed; Downloads, where a shared app or an AppImage is saved), looked at without anything
waiting on one that has gone.

A share that has gone (a NAS switched off, a drive pulled out, a VPN that dropped) doesn't fail what asks it:
the call waits in the kernel, for minutes or for good, and a thread waiting there can't be ended, nor can the
process it is in end until it returns. A share that is there answers in a fraction of a second, so one that
hasn't in SHARE_SECONDS is taken for gone (the never-freeze rule, Nov 2026):

- a quick look (is it there, what is in it, make it, where it really is) is asked by a Python of its own
  (`look`), killed when it hasn't answered in time and not waited for after (procs.END_SECONDS);
- what reads or writes there for a while (a backup made or restored, a file saved) runs on a thread of its own
  that says how it is getting on (`Progress.beat`), and once it hasn't for SHARE_SECONDS it is let go
  (`on_a_thread`): its caller carries on, told so (Stalled), and the thread's next beat ends it, nothing it
  does after that used (DA Media Browser's core/disk.py, Nov 2026)."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from . import procs

SHARE_SECONDS = 10.0

# what a folder that can't take a file's permissions answers chmod with: a desktop's gvfs share (SMB through FUSE:
# Operation not supported), or EPERM where it isn't allowed to. Any other error is the folder's own, and fails what
# was being written (Nov 2026: the user's choice, for backups and then for exports)
REFUSED = frozenset({errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP})


def set_mode(target: Path | str | int, mode: int) -> bool:
    """chmod of a file that isn't private (fchmod, given a file descriptor): an export, an install, a desktop entry.
    A folder that refuses (REFUSED) keeps the file as it lets it be, and this says False; any other error is raised.
    Never for a private file: one of those is this user's alone or isn't written (config.write_private makes it 0600
    from the start; backup._made_private, for the encrypted backup alone, says when it can't be)."""
    try:
        if isinstance(target, int):
            os.fchmod(target, mode)
        else:
            os.chmod(target, mode)
    except OSError as e:
        if e.errno not in REFUSED:
            raise
        return False
    return True


def copy_as_allowed(src: Path | str, dst: Path | str) -> None:
    """shutil.copy2 of a file that isn't private, its mode and times kept where dst's folder allows (set_mode): a
    folder that refuses them keeps the file as it lets it be."""
    shutil.copyfile(src, dst)
    try:
        shutil.copystat(src, dst)
    except OSError as e:
        if e.errno not in REFUSED:
            raise


def copy_tree_as_allowed(src: Path | str, dst: Path | str) -> None:
    """shutil.copytree(src, dst, symlinks=True) of what isn't private (an app's source, installed), each file's and
    folder's mode and times kept where dst's folder allows (copy_as_allowed): copytree failed whole in a folder that
    refuses them (a desktop's gvfs share: Operation not supported) until Nov 2026."""
    os.makedirs(dst)
    with os.scandir(src) as entries:
        found = sorted(entries, key=lambda e: e.name)
    for entry in found:
        target = os.path.join(dst, entry.name)
        if entry.is_symlink():
            os.symlink(os.readlink(entry.path), target)
        elif entry.is_dir():
            copy_tree_as_allowed(entry.path, target)
        else:
            copy_as_allowed(entry.path, target)
    try:
        shutil.copystat(src, dst)
    except OSError as e:
        if e.errno not in REFUSED:
            raise


def runnable(path: Path | str) -> bool:
    """Whether a program put at `path` can be run from there: made executable, on a mount that lets programs run
    (access(2) says no on a noexec one). A desktop's gvfs share refuses chmod but runs it (every file is 0700 there); a
    FAT drive mounted as desktops mount one (showexec) takes the chmod without making it, and runs no AppImage."""
    return os.access(path, os.X_OK)


def cant_install_in(folder: Path | str) -> str:
    """Why an app can't be installed in `folder`: no program can be run from it (runnable)."""
    return (f"{folder} doesn't let a program run from it, so apps can't be installed there. Choose a folder on this "
            "computer in Settings (Install apps it builds to).")


class Stalled(OSError):
    """A folder didn't answer within SHARE_SECONDS: taken for gone."""

    def __init__(self, what: str, seconds: float = SHARE_SECONDS):
        super().__init__(f"{what} didn't answer within {seconds:g} seconds, so it was left: a drive or network share "
                         "that has gone, or isn't connected?")


class LetGo(Exception):
    """Raised in work that was let go (Progress.beat): nobody waits for it any more."""


class Progress:
    """How work on a thread of its own is getting on: `beat` as it goes, which raises LetGo once it was let go."""

    def __init__(self) -> None:
        self.at = time.monotonic()
        self.let_go = False

    def beat(self) -> None:
        if self.let_go:
            raise LetGo()
        self.at = time.monotonic()

    def check(self) -> None:
        """LetGo once it was let go, else nothing: for work given a time in all (it isn't told it is getting on)."""
        if self.let_go:
            raise LetGo()


async def on_a_thread(fn: Callable, *args, what: str, stall: float | None = None):
    """fn(*args, progress) on a thread of its own (a daemon: nothing waits for it at exit), and what it returns or
    raises. Once `progress` hasn't been beaten for `stall` seconds (SHARE_SECONDS), it is let go: Stalled, saying
    `what` didn't answer. Cancelled, it is let go too."""
    stall = SHARE_SECONDS if stall is None else stall
    loop = asyncio.get_running_loop()
    done: asyncio.Future = loop.create_future()
    progress = Progress()

    def hand(ok: bool, value) -> None:
        if not done.done() and not progress.let_go:         # (let go: nobody waits for it, nothing of it is used)
            (done.set_result if ok else done.set_exception)(value)

    def work() -> None:
        try:
            ok, value = True, fn(*args, progress)
        except BaseException as e:  # noqa: BLE001 - handed to the caller
            ok, value = False, e
        try:
            loop.call_soon_threadsafe(hand, ok, value)
        except RuntimeError:
            pass                    # the loop has closed: the app is quitting
    threading.Thread(target=work, daemon=True, name="davibemanager-folder").start()
    try:
        while True:
            finished, _ = await asyncio.wait({done}, timeout=min(1.0, stall / 4))
            if finished:
                return done.result()
            if time.monotonic() - progress.at > stall:
                progress.let_go = True
                raise Stalled(what, stall)
    except BaseException:
        progress.let_go = True
        raise


async def look(script: str, *args: str, timeout: float | None = None):
    """What `script` prints as JSON, run by a Python of its own with `args` (sys.argv[1:]): None when it didn't
    answer within `timeout` (SHARE_SECONDS), or printed nothing that can be read."""
    timeout = SHARE_SECONDS if timeout is None else timeout
    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-S", "-X", "utf8", "-c", REACH + script, *args, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env={})
    except OSError:
        return None                 # (no process to ask with: nothing known)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        await _end(proc)
        return None
    except BaseException:
        await _end(proc)
        raise
    try:
        return json.loads(out.decode("utf-8", "replace") or "null")
    except ValueError:
        return None


async def _end(proc) -> None:
    """A look killed, and waited for procs.END_SECONDS at most: one stuck in the kernel is left to go when it can."""
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        # its output closed here: a wait ends only once it is, and a program it started may hold it open
        pipe = proc._transport.get_pipe_transport(1) if proc._transport else None
        if pipe is not None:
            pipe.close()
        try:
            await asyncio.wait_for(proc.wait(), procs.END_SECONDS)
        except asyncio.TimeoutError:
            pass


# what `look` asks first, of every path it is given: the server of the share it is on. Right after a share has gone,
# the client answers lstat and scandir from its cache for a while (NFS, SMB: 0.02 s, seen on Fedora 44, Nov 2026), and
# a look that only asked those passed: Open started an app, and Open the folder a file manager, that then hung on it.
# statvfs always goes to the server, so a share that has gone doesn't answer it (a path not there yet: the nearest
# folder above it that is). Whatever it says otherwise is left to the look itself.
REACH = r"""
import os as _os, sys as _sys
for _p in _sys.argv[1:]:
    if _p.startswith("/"):
        while _p != "/" and not _os.path.lexists(_p):
            _p = _os.path.dirname(_p)
        try:
            _os.statvfs(_p)
        except OSError:
            pass
del _os, _sys
"""

# what `look` is asked: each prints JSON
# (LIST: "io" when the folder answered with an error of the drive or the share rather than its contents: an
# input/output error, a share that dropped or timed out; a folder that isn't there is only "there": False)
LIST = r"""
import errno, json, os, re, sys
folder, pattern = sys.argv[1], re.compile(sys.argv[2])
found = []
GONE = {errno.EIO, errno.ENOTCONN, errno.EHOSTDOWN, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN,
        errno.ESTALE, errno.ETIMEDOUT, errno.ECONNREFUSED, errno.ECONNRESET, errno.ECONNABORTED, errno.EREMOTEIO,
        errno.ENOMEDIUM}
try:
    with os.scandir(folder) as entries:
        for e in entries:
            if pattern.fullmatch(e.name) and e.is_file():
                st = e.stat()
                found.append([e.name, st.st_size, st.st_mtime])
    print(json.dumps({"there": True, "files": found}))
except OSError as e:
    print(json.dumps({"there": False, "files": [], "io": e.errno in GONE}))
"""

MAKE = r"""
import json, os, sys
try:
    os.makedirs(sys.argv[1], mode=0o700, exist_ok=True)
    print(json.dumps({"ok": os.path.isdir(sys.argv[1])}))
except OSError as e:
    print(json.dumps({"ok": False, "error": e.strerror or str(e)}))
"""

REAL = r"""
import json, os, sys
print(json.dumps([os.path.realpath(p) for p in sys.argv[1:]]))
"""

IS_FILE = r"""
import json, os, sys
print(json.dumps(os.path.isfile(sys.argv[1])))
"""

KIND = r"""
import json, os, sys
p = sys.argv[1]
print(json.dumps("folder" if os.path.isdir(p) else "file" if os.path.exists(p) else ""))
"""


async def real_paths(*paths: str, what: str = "That folder") -> list[str]:
    """os.path.realpath of each, asked by a Python of its own: Stalled when it didn't answer in SHARE_SECONDS (a
    link, or a folder on the way, on a share that has gone)."""
    found = await look(REAL, *paths)
    if not isinstance(found, list) or len(found) != len(paths):
        raise Stalled(what)
    return [str(p) for p in found]


async def make(path: str, what: str = "The folder") -> None:
    """The folder made (0700, its parents too) if it isn't there: Stalled when it didn't answer, OSError when it
    couldn't be made."""
    found = await look(MAKE, path)
    if not isinstance(found, dict):
        raise Stalled(what)
    if not found.get("ok"):
        raise OSError(f"{what} couldn't be made: {found.get('error') or 'it is not a folder'}")


async def is_file(path: str, what: str = "That file") -> bool:
    found = await look(IS_FILE, path)
    if not isinstance(found, bool):
        raise Stalled(what)
    return found


async def kind(path: str, what: str = "That folder") -> str:
    """"folder", "file" or "" (not there), asked by a Python of its own: Stalled when it didn't answer."""
    found = await look(KIND, path)
    if found not in ("folder", "file", ""):
        raise Stalled(what)
    return found
