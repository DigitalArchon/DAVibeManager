"""Secret storage in the OS keyring (Secret Service on Linux).

Right after login the keyring may not be there yet: started with the session, the app can ask
before the Secret Service runs or before the user's keyring is unlocked. A key that can't be read
then is not a key that isn't there: reading raises KeyringUnavailable, and a key that isn't stored
reads as None. The keyring library picks its backend once per process; if it settled on none (no
Secret Service yet), it is asked to look again before a use (at most every LOOK_AGAIN_SECONDS). A
backend that isn't a secure one (priority below 1: none at all, or one that keeps secrets in a plain
file) is never used: nothing is stored in it, or read from it, and KeyringUnavailable says so. Until
Nov 2026 it was only reported (backend_error) and written to all the same (DA Private Coder's
creds._backend).

A keyring that is locked asks for its password, and waits for the answer: for good when nobody is
there to give it (no prompt shown, or one nobody sees), and the Secret Service itself can take
D-Bus's 25 seconds to say it isn't there. Until Nov 2026 every read waited that long on the thread
that asked: before the window appeared, and on the event loop that serves the window, the gateway
and every podman call, at each redraw. So the keyring is asked on a thread of its own, one call at a
time, and a call it hasn't answered within ANSWER_SECONDS fails as a locked keyring does
(NotAnswering, a KeyringUnavailable). While a call that went unanswered is still waiting, the calls
after it fail at once rather than wait behind it; once the keyring answers (its password given), it
is asked again as before. A call given up before it began is never made late, and what one given up
while it ran returns is not used (DA Media Browser's creds._call). A read that failed is not asked
again for FAILED_SECONDS (a redraw reads every key: one look a few seconds is enough), unless the
caller asks again on purpose (`again`: the wait for the keyring, the Retry button).

What has been read is kept in memory for the rest of the run (and what is stored or deleted here
with it): every model request and every redraw of the window needs the key, and a keyring that
locked itself again (KWallet's timeout) would otherwise stop the whole app on its password prompt."""

from __future__ import annotations

import queue
import threading
import time

import keyring
import keyring.core
from keyring.errors import PasswordDeleteError

SERVICE = "davibemanager"

ANSWER_SECONDS = 2.0          # a keyring call not answered within this long fails, as a locked keyring does
FAILED_SECONDS = 3.0          # a read that failed is asked again after this long, no sooner (unless asked to)
LOOK_AGAIN_SECONDS = 10.0     # no secure backend: the keyring library looks for one again at most this often
BACKEND_SECONDS = 10.0        # what backend_error said, said again for this long (every redraw asks it)


class KeyringUnavailable(Exception):
    """The keyring couldn't be read or written: not running yet, locked, or none at all."""


class NotAnswering(KeyringUnavailable):
    """The keyring didn't answer in time (or a call before this one is still waiting for it)."""

    def __init__(self):
        super().__init__(f"Your keyring didn't answer within {ANSWER_SECONDS:g} seconds: it may be locked, "
                         "waiting for its password")


class _Call:
    __slots__ = ("fn", "args", "done", "value", "error", "given_up")

    def __init__(self, fn, args):
        self.fn, self.args = fn, args
        self.done = threading.Event()
        self.value = self.error = None
        self.given_up = False


class _Asker:
    """The one thread the keyring is asked on, a call at a time, and the call it is making now."""

    def __init__(self):
        self.calls: queue.SimpleQueue = queue.SimpleQueue()
        self.current: _Call | None = None
        self.thread = threading.Thread(target=self._ask, daemon=True, name="davibemanager-keyring")
        self.thread.start()

    def _ask(self) -> None:
        while True:
            call = self.calls.get()
            with _lock:
                if call.given_up:
                    continue            # its caller has gone on without it: never made late
                self.current = call
            try:
                call.value = call.fn(*call.args)
            except BaseException as e:  # noqa: BLE001 - handed to the caller
                call.error = e
            with _lock:
                self.current = None
            call.done.set()


_lock = threading.Lock()
_asker: _Asker | None = None


def _call(fn, *args):
    """fn(*args) on the keyring's own thread. NotAnswering if it isn't answered within ANSWER_SECONDS,
    or at once while a call before it that went unanswered is still waiting."""
    global _asker
    call = _Call(fn, args)
    with _lock:
        if _asker is not None and _asker.current is not None and _asker.current.given_up:
            raise NotAnswering()
        if _asker is None or not _asker.thread.is_alive():
            _asker = _Asker()
        _asker.calls.put(call)
    if not call.done.wait(ANSWER_SECONDS):
        with _lock:
            call.given_up = True
        if not call.done.is_set():
            raise NotAnswering()
    if call.error is not None:
        raise call.error
    return call.value


_looked_at = 0.0


def _backend():
    """The keyring's backend, if it is a secure one; else KeyringUnavailable, saying what to do. On the
    keyring's own thread (`_call`): asking a backend its priority asks D-Bus whether its service runs."""
    global _looked_at
    backend = keyring.get_keyring()
    if getattr(backend, "priority", 0) < 1 and time.monotonic() - _looked_at >= LOOK_AGAIN_SECONDS:
        _looked_at = time.monotonic()
        keyring.core.init_backend()          # the Secret Service may have started since
        backend = keyring.get_keyring()
    if getattr(backend, "priority", 0) < 1:
        raise KeyringUnavailable(
            f"No secure keyring backend available ({type(backend).__name__}). "
            "Install and unlock a Secret Service provider such as gnome-keyring or KWallet.")
    return backend


def _backend_problem() -> str | None:
    try:
        _backend()
    except KeyringUnavailable as e:
        return str(e)
    except Exception as e:  # noqa: BLE001 - any backend failure is reportable
        return f"Keyring unavailable: {e}"
    return None


_backend_said: tuple[float, str | None] | None = None


def backend_error() -> str | None:
    """Return a human-readable problem if no usable keyring backend exists. Asked at every redraw: what it
    found is said again for BACKEND_SECONDS."""
    global _backend_said
    if _backend_said is not None and time.monotonic() - _backend_said[0] < BACKEND_SECONDS:
        return _backend_said[1]
    try:
        said = _call(_backend_problem)
    except NotAnswering as e:
        said = str(e)
    _backend_said = (time.monotonic(), said)
    return said


_known: dict[tuple[str, str], str | None] = {}
_failed: dict[tuple[str, str], tuple[float, KeyringUnavailable]] = {}


def forget() -> None:
    """Read everything from the keyring again (a restore brought other keys; tests). A keyring still
    waiting on a call is left to it: the next call is asked on a thread of its own."""
    global _asker, _backend_said, _looked_at
    _known.clear()
    _failed.clear()
    _backend_said, _looked_at = None, 0.0
    with _lock:
        if _asker is not None and _asker.current is not None:
            _asker = None


def retry() -> None:
    """The keyring asked again at the next read, whatever failed lately (the user unlocked it: Retry)."""
    global _backend_said
    _failed.clear()
    _backend_said = None


def _user(kind: str, name: str) -> str:
    return f"{kind}:{name}"


def _set(kind: str, name: str, value: str) -> None:
    backend = _backend()
    try:
        backend.set_password(SERVICE, _user(kind, name), value)
    except Exception as e:  # noqa: BLE001 - said to the user as it is
        raise KeyringUnavailable(f"Your keyring couldn't store the key: {e}") from e


def set_secret(kind: str, name: str, value: str) -> None:
    _call(_set, kind, name, value)
    _known[(kind, name)] = value
    _failed.pop((kind, name), None)


def _get(kind: str, name: str) -> str | None:
    backend = _backend()
    try:
        return backend.get_password(SERVICE, _user(kind, name))
    except Exception as e:  # noqa: BLE001 - locked, not running yet, or none (never kept: asked again)
        raise KeyringUnavailable(str(e) or type(e).__name__) from e


def get_secret(kind: str, name: str, again: bool = False) -> str | None:
    """The secret, from memory once it has been read. A read that failed fails again at once for
    FAILED_SECONDS, unless `again` asks the keyring now."""
    key = (kind, name)
    if key in _known:
        return _known[key]
    failed = _failed.get(key)
    if failed is not None and not again and time.monotonic() - failed[0] < FAILED_SECONDS:
        raise KeyringUnavailable(str(failed[1]))
    try:
        value = _call(_get, kind, name)
    except KeyringUnavailable as e:
        _failed[key] = (time.monotonic(), e)
        raise
    _failed.pop(key, None)
    _known[key] = value
    return value


def _delete(kind: str, name: str) -> None:
    user = _user(kind, name)
    try:
        backend = _backend()
    except KeyringUnavailable:
        return                              # nothing secure to have it in
    try:
        try:
            backend.delete_password(SERVICE, user)
        except PasswordDeleteError:
            # "no such password" from the Secret Service, and from KWallet; but KWallet says the same when its
            # unlock prompt was cancelled, so the secret is looked for: still there, and it wasn't deleted
            if backend.get_password(SERVICE, user) is not None:
                raise
    except Exception as e:  # noqa: BLE001 - locked, dismissed, no answer: said as it is
        raise KeyringUnavailable(f"Your keyring couldn't remove it ({e or type(e).__name__}), so nothing was "
                                 "changed") from e


def delete_secret(kind: str, name: str) -> None:
    """Remove a secret; one that isn't there is no error, and neither is having no secure keyring at all (nothing
    is kept in none). Raises KeyringUnavailable when the keyring couldn't be asked: it is locked, its unlock
    prompt was dismissed, the Secret Service didn't answer (in time: NotAnswering). Until Nov 2026 only "no
    such password" was caught: anything else went up as the keyring's own exception from whatever was deleting
    or renaming a provider, half done, and KWallet's cancelled prompt read as "deleted" (DA Toolkit's
    creds.delete_secret)."""
    try:
        _call(_delete, kind, name)
    except NotAnswering as e:
        raise KeyringUnavailable(f"{e}, so nothing was changed") from None
    _known[(kind, name)] = None
    _failed.pop((kind, name), None)


def has_secret(kind: str, name: str) -> bool:
    return get_secret(kind, name) is not None
