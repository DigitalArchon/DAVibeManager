import os
import shutil
import tempfile
from pathlib import Path

# the keyring library's own choice of backend, made the first time it is asked (memory_keyring asks it, to put it
# back after), is one that asks nothing of anyone: looking for the Secret Service had the test bus start a
# gnome-keyring-daemon, which reached the user's own through GNOME_KEYRING_CONTROL (Nov 2026). Every test has its
# memory keyring all the same, and a test that runs the app in a process of its own inherits this
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.fail.Keyring"

import keyring  # noqa: E402
import pytest  # noqa: E402
from keyring.backend import KeyringBackend  # noqa: E402

# the folders short_dir made for the test running, removed when it ends
_SHORT_DIRS: list[Path] = []


def short_dir() -> Path:
    """A folder of the test's own with a short path, for unix sockets (a socket's path is at most 107 bytes,
    which tmp_path's can pass), removed when the test ends (_short_dirs_removed): the sync tests' own
    tempfile.mkdtemp left some 47 empty /tmp/dvm-* folders behind every run."""
    path = Path(tempfile.mkdtemp(prefix="dvm-", dir="/tmp"))
    _SHORT_DIRS.append(path)
    return path


def remove_short_dirs() -> None:
    while _SHORT_DIRS:
        shutil.rmtree(_SHORT_DIRS.pop(), ignore_errors=True)


@pytest.fixture(autouse=True)
def _short_dirs_removed():
    yield
    remove_short_dirs()


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.store = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        from keyring.errors import PasswordDeleteError

        if (service, username) not in self.store:
            raise PasswordDeleteError(username)
        del self.store[(service, username)]


@pytest.fixture(autouse=True)
def memory_keyring(tmp_path, monkeypatch):
    """Never touch the real keyring or real config/data dirs in tests."""
    from davibemanager import creds
    backend = MemoryKeyring()
    old = keyring.get_keyring()
    keyring.set_keyring(backend)
    creds.forget()                       # what an earlier test's keyring held isn't this one's
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    yield backend
    keyring.set_keyring(old)


@pytest.fixture(autouse=True)
def no_secret_service(monkeypatch):
    """Never ask the desktop's own Secret Service whether it is locked (creds._state): xvfb hides
    windows only, the session bus is still the real one. A test asks a stand-in of its own."""
    try:
        import secretstorage
    except ImportError:
        return

    def no_bus(*a, **k):
        raise secretstorage.exceptions.SecretServiceNotAvailableException("not in tests")
    monkeypatch.setattr(secretstorage, "dbus_init", no_bus)


@pytest.fixture(autouse=True)
def users_environment_is_this_tests(monkeypatch):
    """What the app opens for the user gets the environment as it was before the package sealed its own
    (no_telemetry.user_environment, hostenv.user_env): in a test, the environment as the test sets it. A test of
    the kept copy itself sets one of its own."""
    from davibemanager import no_telemetry
    monkeypatch.setattr(no_telemetry, "_BEFORE", None)


@pytest.fixture(autouse=True)
def dumpable_test_run(monkeypatch):
    """app.main turns core dumps off for its process (no_core_dumps): here that would be the test run's own, for
    every test after it, and an undumpable process can't read its own /proc/self/environ, nor may the desktop portal
    answer it. tests/test_lifecycle.py checks the real thing in a process of its own (DA Toolkit's conftest)."""
    from davibemanager import app

    monkeypatch.setattr(app, "no_core_dumps", lambda: None)
    # nor is webbrowser.open replaced for the whole run (hostenv.open_url is tested by itself)
    monkeypatch.setattr(app.hostenv, "browsers_get_the_original_environment", lambda: None)
    # and no test starts this computer's browser: open_url starts nothing where _launch says it couldn't (a test
    # stands in for _launch and _browsers to see what would be started)
    monkeypatch.setattr(app.hostenv, "_launch", lambda argv: False)


@pytest.fixture
async def env(tmp_path):
    """An engine with one fake provider ("Fake", serving the assistant and the reviewer) and an
    open conversation; no sandbox. Yields (engine, fake API, emitted events)."""
    import httpx

    from davibemanager import creds
    from davibemanager.config import Config, Provider
    from davibemanager.engine import Engine
    from davibemanager.llm.client import LLMClient
    from davibemanager.llm.tee import TeeClient
    from helpers import BASE, FakeAPI

    fake = FakeAPI()
    events = []
    cfg = Config(providers=[Provider("Fake", BASE, builder_url=BASE)])
    cfg.settings.builder_provider = "Fake"
    cfg.settings.review_model = "Fake|reviewer-model"
    engine = Engine(cfg, events.append, tmp_path / "rt", save_config=lambda c: None)
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    engine.models.client_factory = lambda prov, model="": LLMClient(prov.base_url, creds.get_secret("provider", prov.name), http)
    engine.models.tee_factory = lambda base, key, model: TeeClient(
        base, key, model, client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))))
    creds.set_secret("provider", "Fake", "sk-test")
    engine.start_workspace = lambda: None          # no sandbox in unit tests
    await engine.start()
    # most tests build something: an app chat, about an app not built before (computer chats set their own)
    engine.conv.mode, engine.conv.app_name = "app", "an app"
    yield engine, fake, events
    await engine.stop()


@pytest.fixture(autouse=True)
def no_real_app_homes(monkeypatch, tmp_path):
    """Tests never reach this computer's Gear Lever, Shelly or Flatpak: only fakes a test puts in
    tmp_path/bin are found. Nor is this computer Omarchy, unless a test says so."""
    from davibemanager import integrate, omarchy

    monkeypatch.setattr(omarchy, "_detected", None)
    monkeypatch.setattr(integrate, "_detected", None)       # what an earlier test's computer had isn't this one's

    def which(name):
        fake = tmp_path / "bin" / name
        return str(fake) if fake.exists() else None
    monkeypatch.setattr(integrate, "_which", which)


@pytest.fixture(autouse=True)
def no_real_podman(request, monkeypatch):
    """Unit tests never run podman on this computer (its real sandbox is there): a test that makes the
    engine think the sandbox runs would otherwise stop it when it ends. Only -m podman tests may.
    Nor do they start the sandbox's watcher (Engine._guard_sandbox), a real process that outlives them
    and stops this computer's sandbox once they're done, or end the app's own watcher of it."""
    if request.node.get_closest_marker("podman"):
        return
    from davibemanager import engine as engine_mod
    from davibemanager import netpolicy
    from davibemanager.workspace import podman
    monkeypatch.setattr(netpolicy, "router_public_addresses", lambda timeout=0.6: [])   # no asking this network's router
    monkeypatch.setattr(engine_mod.Engine, "_guard_sandbox", lambda self: None)
    end_guards = engine_mod._end_old_guards
    monkeypatch.setattr(engine_mod, "_end_old_guards",
                        lambda sandbox: None if sandbox == podman.APP_SANDBOX else end_guards(sandbox))
    calls, real = [], podman.run

    async def run(argv, **kw):
        if argv and argv[0] != podman.podman():
            return await real(argv, **kw)       # the runner itself, tested with other commands
        calls.append(argv)
        return 0, ""
    monkeypatch.setattr(podman, "run", run)
    return calls
