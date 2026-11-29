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
locked itself again (KWallet's timeout) would otherwise stop the whole app on its password prompt.

A locked keyring is asked to unlock only for something the user did (`users_own`: Unlock on the
keyring screen, the first run's key, Settings' providers, a backup made or restored, its password).
Its unlock prompt is the desktop keyring's, not the app's: it stays up after the app has given up
on it, and after the app has quit, and each call that asks while the keyring is locked queues
another. Until Nov 2026 the start read the assistant's key, the wait for the keyring asked again
every 3 seconds for 15 minutes, and each read of a locked keyring raised a prompt: KDE Wallet showed
14, one after another, after 12 starts, and a prompt cancelled was followed by the next. Nor can a
prompt be taken back: Prompt.Dismiss leaves KDE's dialog up, and closes GNOME Keyring 50's by
bringing its whole daemon down (seen live, Nov 2026). So whether the keyring is locked is found
first, without unlocking it (the collection's Locked property, which raises no prompt), and a call
that may not unlock it fails at once (Locked, a KeyringUnavailable). While one prompt waits for its
password, the calls after it fail at once (Unlocking): never a second."""

from __future__ import annotations

import contextlib
import contextvars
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


class Unlocking(NotAnswering):
    """The keyring is locked, and its prompt for the password (raised by something the user did) hasn't been
    answered yet."""

    def __init__(self):
        KeyringUnavailable.__init__(self, "Your keyring is locked and asks for its password: unlock it, then try again")


class Locked(KeyringUnavailable):
    """The keyring is locked, and nothing the user did needed it unlocked: it wasn't asked to (no prompt), and
    nothing was read, stored or removed."""

    def __init__(self):
        super().__init__("Your keyring is locked, so the keys saved in it can't be read until it is unlocked")


# Set while something the user did is being done (users_own): a locked keyring may be asked to unlock then.
_users_own: contextvars.ContextVar[bool] = contextvars.ContextVar("davibemanager_users_own", default=False)


@contextlib.contextmanager
def users_own():
    """What is done inside is something the user did that needs the keyring (a route of theirs): a locked keyring
    is asked to unlock, raising its prompt for the password, once. Outside it, never."""
    token = _users_own.set(True)
    try:
        yield
    finally:
        _users_own.reset(token)


class _Call:
    __slots__ = ("fn", "args", "done", "value", "error", "given_up", "unlocking")

    def __init__(self, fn, args):
        self.fn, self.args = fn, args
        self.done = threading.Event()
        self.value = self.error = None
        self.given_up = False
        self.unlocking = False          # it found the keyring locked, and asked it to unlock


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
            _making.call = call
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
            raise _unanswered(_asker.current)
        if _asker is None or not _asker.thread.is_alive():
            _asker = _Asker()
        _asker.calls.put(call)
    if not call.done.wait(ANSWER_SECONDS):
        with _lock:
            call.given_up = True
        if not call.done.is_set():
            raise _unanswered(call)
    if call.error is not None:
        raise call.error
    return call.value


def _unanswered(call: _Call) -> NotAnswering:
    return Unlocking() if call.unlocking else NotAnswering()


# the call the keyring's thread is making (each _Asker's own thread sets it before a call)
_making = threading.local()

# What the Secret Service collection the keys are kept in was found to be (_state).
OPEN, LOCKED, NONE, UNKNOWN = "open", "locked", "none", "unknown"
DEFAULT_COLLECTION = "/org/freedesktop/secrets/aliases/default"
# keyring's backends that keep secrets in a Secret Service collection (KWallet's: the same wallet, which KDE's
# ksecretd serves as one)
_SECRET_SERVICE = ("keyring.backends.SecretService", "keyring.backends.libsecret", "keyring.backends.kwallet")


def _collection_of(backend) -> str | None:
    """The Secret Service collection `backend` keeps secrets in (a chain of backends: the first of them that does),
    or None for one that keeps none there."""
    for one in getattr(backend, "backends", None) or [backend]:
        if type(one).__module__ in _SECRET_SERVICE:
            return getattr(one, "preferred_collection", None) or DEFAULT_COLLECTION
    return None


def _state(backend) -> str:
    """Whether the collection `backend` keeps secrets in is OPEN or LOCKED, or NONE when there's none (keyring would
    make one, asking for a password for it), found without unlocking it: its Locked property, which neither KDE
    Wallet nor GNOME Keyring raises a prompt for. UNKNOWN for a backend that keeps nothing in the Secret Service, or
    one that can't be asked: its own call says why."""
    path = _collection_of(backend)
    if path is None:
        return UNKNOWN
    try:
        import secretstorage
        from secretstorage.exceptions import ItemNotFoundException
    except ImportError:
        return UNKNOWN
    try:
        bus = secretstorage.dbus_init()
    except Exception:  # noqa: BLE001 - no session bus: the backend's call says so
        return UNKNOWN
    try:
        return LOCKED if secretstorage.Collection(bus, path).is_locked() else OPEN
    except ItemNotFoundException:
        return NONE
    except Exception:  # noqa: BLE001 - not answering: the backend's call says so
        return UNKNOWN
    finally:
        bus.close()


_seen = [UNKNOWN, float("-inf")]        # what _state last found, and when


def _may_ask(backend, unlock: bool, making: bool = False) -> str:
    """On the keyring's thread, before a call that would unlock a locked keyring: what its collection was found to
    be. Raises Locked when it is locked (or, `making` an entry, not there yet: making one asks for a password too)
    and the call may not unlock it; marks the call as unlocking when it may."""
    state = _state(backend)
    _seen[:] = [state, time.monotonic()]
    if state == LOCKED or (state == NONE and making):
        if not unlock:
            raise Locked()
        call = getattr(_making, "call", None)
        if call is not None:
            with _lock:
                call.unlocking = True
    return state


def found_locked() -> bool:
    """Whether the keyring was locked when last looked at, or asks for its password now (asks nothing)."""
    with _lock:
        if _asker is not None and _asker.current is not None and _asker.current.unlocking:
            return True
    return _seen[0] == LOCKED


def _unlock(unlock: bool | None) -> bool:
    return _users_own.get() if unlock is None else unlock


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


def _set(kind: str, name: str, value: str, unlock: bool) -> None:
    backend = _backend()
    _may_ask(backend, unlock, making=True)
    try:
        backend.set_password(SERVICE, _user(kind, name), value)
    except Exception as e:  # noqa: BLE001 - said to the user as it is
        raise KeyringUnavailable(f"Your keyring couldn't store the key: {e}") from e


def set_secret(kind: str, name: str, value: str, unlock: bool | None = None) -> None:
    """Store a secret. A locked keyring is asked to unlock only with `unlock` (by default: inside users_own);
    otherwise Locked."""
    _call(_set, kind, name, value, _unlock(unlock))
    _known[(kind, name)] = value
    _failed.pop((kind, name), None)


def _get(kind: str, name: str, unlock: bool) -> str | None:
    backend = _backend()
    if _may_ask(backend, unlock) == NONE:
        return None                     # nowhere anything is kept yet (none is made to read from)
    try:
        return backend.get_password(SERVICE, _user(kind, name))
    except Exception as e:  # noqa: BLE001 - locked, not running yet, or none (never kept: asked again)
        raise KeyringUnavailable(str(e) or type(e).__name__) from e


def get_secret(kind: str, name: str, again: bool = False, unlock: bool | None = None) -> str | None:
    """The secret, from memory once it has been read. A read that failed fails again at once for
    FAILED_SECONDS, unless `again` asks the keyring now. A locked keyring is asked to unlock only with
    `unlock` (by default: inside users_own), which asks it now too; otherwise Locked."""
    unlock = _unlock(unlock)
    key = (kind, name)
    if key in _known:
        return _known[key]
    failed = _failed.get(key)
    if failed is not None and not (again or unlock) and time.monotonic() - failed[0] < FAILED_SECONDS:
        raise type(failed[1])() if isinstance(failed[1], (Locked, NotAnswering)) else KeyringUnavailable(str(failed[1]))
    try:
        value = _call(_get, kind, name, unlock)
    except KeyringUnavailable as e:
        _failed[key] = (time.monotonic(), e)
        raise
    _failed.pop(key, None)
    _known[key] = value
    return value


def _delete(kind: str, name: str, unlock: bool) -> None:
    user = _user(kind, name)
    try:
        backend = _backend()
    except KeyringUnavailable:
        return                              # nothing secure to have it in
    if _may_ask(backend, unlock) == NONE:
        return                              # nowhere anything is kept yet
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


def delete_secret(kind: str, name: str, unlock: bool | None = None) -> None:
    """Remove a secret; one that isn't there is no error, and neither is having no secure keyring at all (nothing
    is kept in none). Raises KeyringUnavailable when the keyring couldn't be asked: it is locked, its unlock
    prompt was dismissed, the Secret Service didn't answer (in time: NotAnswering). Until Nov 2026 only "no
    such password" was caught: anything else went up as the keyring's own exception from whatever was deleting
    or renaming a provider, half done, and KWallet's cancelled prompt read as "deleted" (DA Toolkit's
    creds.delete_secret)."""
    try:
        _call(_delete, kind, name, _unlock(unlock))
    except (NotAnswering, Locked) as e:
        raise KeyringUnavailable(f"{e}, so nothing was changed") from None
    _known[(kind, name)] = None
    _failed.pop((kind, name), None)


def has_secret(kind: str, name: str) -> bool:
    return get_secret(kind, name) is not None
