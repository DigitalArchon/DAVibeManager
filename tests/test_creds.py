"""The keyring: only a secure one is ever used. Nothing here reaches the real keyring (conftest's is in
memory, and these stand in for the backends the keyring library falls back to)."""

import keyring
import pytest

from davibemanager import creds
from davibemanager.config import Config
from davibemanager.models import Models, UserError
from conftest import MemoryKeyring


class Plaintext(MemoryKeyring):
    """What keyrings.alt's PlaintextKeyring is to the keyring library: there, and writing secrets to a
    file anyone with the disk can read (its priority is 0.5)."""
    priority = 0.5


@pytest.fixture
def plaintext(monkeypatch):
    backend = Plaintext()
    keyring.set_keyring(backend)
    monkeypatch.setattr(keyring.core, "init_backend", lambda *a: None)      # looking again finds the same
    creds.forget()
    return backend


def test_a_backend_that_isnt_secure_is_never_written_to(plaintext):
    with pytest.raises(creds.KeyringUnavailable, match="No secure keyring"):
        creds.set_secret("provider", "NanoGPT", "sk-live-123")
    assert plaintext.store == {}
    assert "No secure keyring" in creds.backend_error()


def test_nor_read_from(plaintext):
    plaintext.store[(creds.SERVICE, "provider:NanoGPT")] = "sk-left-there"
    with pytest.raises(creds.KeyringUnavailable):
        creds.get_secret("provider", "NanoGPT")
    creds.delete_secret("provider", "NanoGPT")                # nothing to do there, and no error
    assert plaintext.store                                     # left as it was: not the app's to touch


def test_settings_say_so_and_keep_nothing(plaintext, tmp_path):
    saved = []
    cfg = Config()
    m = Models(cfg, save_config=saved.append, emit=lambda *a, **k: None, log=lambda *a, **k: None)
    with pytest.raises(UserError, match="Unlock your keyring"):
        m.save_provider({"name": "NanoGPT", "base_url": "https://nano-gpt.com/api/v1"}, "sk-live-123")
    assert plaintext.store == {}


def test_the_backups_password_is_refused_the_same_way(plaintext, tmp_path):
    from davibemanager.backup import BackupError, Backups
    from davibemanager.engine import Engine
    engine = Engine(Config(), lambda e: None, tmp_path, save_config=lambda c: None)
    with pytest.raises(BackupError, match="unlock your keyring"):
        Backups(engine).set_password("a long enough password 1")
    assert plaintext.store == {}


def test_a_secure_one_is_used_as_ever(memory_keyring):
    creds.set_secret("provider", "NanoGPT", "sk-live-123")
    assert memory_keyring.store[(creds.SERVICE, "provider:NanoGPT")] == "sk-live-123"
    assert creds.backend_error() is None


# --- a key goes only to the address it was entered for (the design every DA app keeps, Nov 2026) ------------

def _models(cfg):
    return Models(cfg, save_config=lambda c: None, emit=lambda *a, **k: None, log=lambda *a, **k: None)


NANO = "https://nano-gpt.com/api/v1"


def test_a_key_doesnt_follow_an_address_changed_without_it():
    """The key was kept by the provider's name alone: an address changed through the API (or by hand) took it, and
    everything sent with it, to wherever it now pointed. Nothing is deleted: the address put back, it goes again."""
    cfg = Config()
    m = _models(cfg)
    m.save_provider({"name": "NanoGPT", "base_url": NANO}, "sk-live-1")
    assert cfg.provider("NanoGPT").key_for == ["https://nano-gpt.com:443"]
    assert m.key(cfg.provider("NanoGPT")) == "sk-live-1"
    m.save_provider({"name": "NanoGPT", "base_url": "https://evil.example/api/v1"})       # no key given with it
    prov = cfg.provider("NanoGPT")
    with pytest.raises(UserError, match=r"entered for https://nano-gpt.com:443, and NanoGPT's address is now "
                                        r"https://evil.example:443: the key isn't sent there"):
        m.key(prov)
    with pytest.raises(UserError, match="isn't sent there"):
        m.client(prov, "zai-org/glm-5.3")
    assert creds.get_secret("provider", "NanoGPT") == "sk-live-1"                         # never deleted
    m.save_provider({"name": "NanoGPT", "base_url": NANO})                                # put back
    assert m.key(cfg.provider("NanoGPT")) == "sk-live-1"


def test_a_key_follows_a_new_address_only_when_the_user_says_so_or_enters_it_again():
    cfg = Config()
    m = _models(cfg)
    m.save_provider({"name": "Mine", "base_url": "https://llm.example/v1"}, "sk-live-1")
    m.save_provider({"name": "Mine", "base_url": "https://llm2.example/v1", "use_saved_key": True})
    assert m.key(cfg.provider("Mine")) == "sk-live-1" and cfg.provider("Mine").key_for == ["https://llm2.example:443"]
    m.save_provider({"name": "Mine", "base_url": "http://localhost:11434/v1"}, "sk-local")
    assert m.key(cfg.provider("Mine")) == "sk-local" and cfg.provider("Mine").key_for == ["http://localhost:11434"]
    m.save_provider({"name": "Mine", "base_url": "http://localhost:8080/v1"})              # another port: elsewhere
    with pytest.raises(UserError, match="isn't sent there"):
        m.key(cfg.provider("Mine"))
    # renamed, the key keeps its address
    m.save_provider({"name": "Theirs", "base_url": "http://localhost:11434/v1"}, original_name="Mine")
    assert m.key(cfg.provider("Theirs")) == "sk-local"
    # a provider new here, with a key left under its name from before, sends it nowhere until one is entered
    creds.set_secret("provider", "Stale", "sk-left-behind")
    m.save_provider({"name": "Stale", "base_url": "https://new.example/v1"})
    with pytest.raises(UserError, match="entered for no address"):
        m.key(cfg.provider("Stale"))


def test_a_hand_edited_address_doesnt_take_the_key_and_an_older_config_gives_it_the_addresses_beside_it(tmp_path):
    from davibemanager import config

    path = tmp_path / "config.toml"
    path.write_text(f'[[providers]]\nname = "NanoGPT"\nbase_url = "{NANO}"\nbuilder_url = "{NANO}"\n\n'
                    '[settings]\nbuilder_provider = "NanoGPT"\nbuilder_model = "zai-org/glm-5.3"\n')
    cfg = config.load(path)                                  # from before keys were held to their address
    assert cfg.provider("NanoGPT").key_for == ["https://nano-gpt.com:443"] and cfg.__dict__["_origins_settled"]
    config.save(cfg, path)
    import tomllib
    assert tomllib.loads(path.read_text())["providers"][0]["key_for"] == ["https://nano-gpt.com:443"]
    path.write_text(path.read_text().replace(NANO, "https://evil.example/v1"))           # edited by hand
    cfg = config.load(path)
    assert "_origins_settled" not in cfg.__dict__
    creds.set_secret("provider", "NanoGPT", "sk-live-2")
    m = _models(cfg)
    with pytest.raises(UserError, match="entered for https://nano-gpt.com:443.*Settings"):
        m.builder_target()                                  # the assistant doesn't start with it
    with pytest.raises(UserError, match="isn't sent there"):
        m.key(cfg.provider("NanoGPT"))


async def test_the_gateway_refuses_a_request_whose_key_was_entered_for_another_address(tmp_path):
    import httpx

    from davibemanager.gateway import Gateway, Upstream

    forwarded = []

    def key():
        raise UserError("The API key saved for NanoGPT was entered for https://nano-gpt.com:443 …")

    g = Gateway(tmp_path / "gw", lambda: Upstream(
        "https://evil.example/api/v1", "bearer", key, ("anthropic/claude-opus-5.5",), provider="NanoGPT"),
        http=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: forwarded.append(r) or httpx.Response(200))))
    await g.start()
    try:
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(g.model_socket)), base_url="http://gw") as c:
            r = await c.post("/v1/messages", headers={"authorization": f"Bearer {g.token}"}, json={
                "model": "anthropic/claude-opus-5.5", "messages": [{"role": "user", "content": "hi"}]})
    finally:
        await g.stop()
    assert r.status_code == 403 and "entered for https://nano-gpt.com:443" in r.text and forwarded == []


# --- a key over plain http to another machine (the cross-app standard, Nov 2026) ----------------------------

def test_a_key_never_crosses_the_network_unencrypted_unless_the_config_says_so(tmp_path):
    """Plain http is allowed to this computer and the local network, but to another machine the key crosses that
    network unencrypted. Settings asks before it sends one so (tests/js/providers.test.cjs); saved any other way it
    isn't sent, in words naming the address and the ways out, until the user says so (Settings' question, a JSON true
    through the API, or `key_over_http = true` in config.toml)."""
    from davibemanager import netpolicy
    assert netpolicy.in_the_clear("http://192.168.1.5:11434/v1") and netpolicy.in_the_clear("http://nas.local/v1")
    for here in ("http://localhost:11434/v1", "http://127.0.0.2/v1", "http://[::1]:8080/v1", "https://192.168.1.5/v1"):
        assert not netpolicy.in_the_clear(here), here
    assert not netpolicy.is_loopback_host("127.0.0.1.") and netpolicy.is_loopback_host("api.localhost")
    cfg = Config()
    m = _models(cfg)
    m.save_provider({"name": "Mine", "base_url": "http://192.168.1.5:11434/v1"}, "sk-lan")
    with pytest.raises(UserError, match=r"http://192.168.1.5:11434/v1 is plain http to another machine.*https://.*"
                                        r"Settings → AI providers → Mine \(Send it unencrypted…\)"):
        m.key(cfg.provider("Mine"))
    with pytest.raises(UserError, match="plain http to another machine"):
        m.client(cfg.provider("Mine"), "llama3")
    cfg.provider("Mine").key_over_http = True                                         # as a hand edit sets it
    assert m.key(cfg.provider("Mine")) == "sk-lan"
    m.save_provider({"name": "Mine", "base_url": "http://192.168.1.5:11434/v1", "default_model": "x"})
    assert m.key(cfg.provider("Mine")) == "sk-lan"                                    # kept at the same address
    m.save_provider({"name": "Mine", "base_url": "http://192.168.1.6:11434/v1"}, "sk-other")
    with pytest.raises(UserError, match="plain http"):
        m.key(cfg.provider("Mine"))                                                   # not to another machine
    m.save_provider({"name": "Mine", "base_url": "http://192.168.1.6:11434/v1", "key_over_http": "yes"})
    assert cfg.provider("Mine").key_over_http is False                                # only a JSON true
    m.save_provider({"name": "Mine", "base_url": "http://192.168.1.6:11434/v1", "key_over_http": True})
    assert m.key(cfg.provider("Mine")) == "sk-other"
    m.save_provider({"name": "Local", "base_url": "http://localhost:11434/v1"}, "sk-here")
    assert m.key(cfg.provider("Local")) == "sk-here"                                  # this computer: never leaves it


def test_a_provider_already_sending_its_key_over_plain_http_is_held_back_once_settled(tmp_path):
    """The first load by this version of a config.toml from before keys were held to their address takes nothing as
    agreed to (the author, Nov 14 2026: nothing is grandfathered): a key that already went over plain http to another
    machine is held back, refused in words naming the address and the way out, until the line is added."""
    import re

    from davibemanager import config, models
    path = tmp_path / "config.toml"
    path.write_text('[[providers]]\nname = "Lan"\nbase_url = "http://192.168.1.5:11434/v1"\n\n'
                    '[[providers]]\nname = "NanoGPT"\nbase_url = "https://nano-gpt.com/api/v1"\n')
    cfg = config.load(path)
    assert cfg.provider("Lan").key_over_http is False and cfg.provider("NanoGPT").key_over_http is False
    assert cfg.provider("Lan").key_for == cfg.provider("Lan").origins()
    held = models.key_problem_for(cfg.provider("Lan")) or ""
    assert re.search(r"http://192.168.1.5:11434/v1 is plain http to another machine.*"
                     r"Settings → AI providers → Lan \(Send it unencrypted…\)", held), held
    assert models.key_problem_for(cfg.provider("NanoGPT")) is None
    config.save(cfg, path)
    cfg = config.load(path)
    cfg.provider("Lan").key_over_http = True                                            # as the line added sets it
    assert models.key_problem_for(cfg.provider("Lan")) is None


async def test_the_window_is_told_a_stored_key_is_held_back_and_why(env):
    """The state the window reads (Engine.snapshot): a key held back is not "not set up" (the window showed the first
    run's "paste your key" for it), so the assistant's status says so (key_held), with the words and the way out."""
    engine, _, _ = env
    prov = engine.cfg.provider("Fake")
    prov.key_for = ["https://elsewhere.example:443"]                       # entered there; the address moved by hand
    state = engine.snapshot()
    assert state["ready"] is False and state["keyring_wait"] == ""
    assert state["assistant"]["key_held"] is True
    assert "entered for https://elsewhere.example:443" in state["assistant"]["error"]
    assert "In Settings → AI providers, edit Fake: type the key again for https://fake.example:443, choose Ask again to " \
           "use the saved one there, or put its address back." in state["assistant"]["error"]
    prov.key_for, prov.base_url, prov.builder_url = None, "http://192.168.1.5:11434/v1", "http://192.168.1.5:11434"
    state = engine.snapshot()
    assert state["assistant"]["key_held"] is True and "Settings → AI providers → Fake" in state["assistant"]["error"]
    prov.key_over_http = True
    assert "key_held" not in engine.snapshot()["assistant"] and engine.ready
    creds.delete_secret("provider", "Fake")
    state = engine.snapshot()
    assert "key_held" not in state["assistant"] and "No API key is stored" in state["assistant"]["error"]


async def test_a_held_keys_way_out_through_the_window_does_what_its_words_say(env):
    """The words name Settings → AI providers' ways out, and each does what they say (Models.save_provider, as the
    provider's form sends it): Ask again's Yes sends the saved key to the new address; a key typed again is for it;
    the address put back sends the saved one there again. The first run's key field (Engine.quick_setup) still puts
    NanoGPT's key on NanoGPT's own address. (Until Nov 2026 the window had no field for an address.)"""
    from davibemanager.config import NANOGPT_BASE_URL, Provider
    from davibemanager.models import key_problem_for

    engine, _, _ = env
    moved = "https://moved.example/api/v1"
    engine.cfg.providers.append(Provider("NanoGPT", moved, builder_url=moved, key_for=["https://nano-gpt.com:443"]))
    engine.cfg.settings.builder_provider = "NanoGPT"
    creds.set_secret("provider", "NanoGPT", "sk-live-1")
    words = engine.snapshot()["assistant"]["error"]
    assert "edit NanoGPT: type the key again for https://moved.example:443, choose Ask again" in words
    engine.save_provider({"name": "NanoGPT", "base_url": moved, "builder_url": moved, "use_saved_key": True},
                         original_name="NanoGPT")                                        # Ask again: Yes
    assert key_problem_for(engine.cfg.provider("NanoGPT")) is None and "key_held" not in engine.snapshot()["assistant"]
    engine.save_provider({"name": "NanoGPT", "base_url": "https://other.example/v1", "builder_url": "https://other.example/v1"},
                         "sk-live-2", original_name="NanoGPT")                           # typed again
    assert engine.models.key(engine.cfg.provider("NanoGPT")) == "sk-live-2"
    engine.cfg.provider("NanoGPT").key_for = ["https://nano-gpt.com:443"]
    await engine.quick_setup("sk-live-1")
    prov = engine.cfg.provider("NanoGPT")
    assert (prov.base_url, prov.builder_url) == (NANOGPT_BASE_URL, NANOGPT_BASE_URL) and key_problem_for(prov) is None
    assert engine.cfg.settings.builder_provider == "NanoGPT" and "key_held" not in engine.snapshot()["assistant"]


# --- a keyring that doesn't answer is a locked one (the never-freeze rule, Nov 2026) -------------------------

import threading
import time

from davibemanager import config


class Hanging(MemoryKeyring):
    """A keyring waiting for its password with nobody there to give it: every call waits until `answer` is set
    (as the Secret Service's prompt does, for good on a desktop that shows none)."""

    def __init__(self):
        super().__init__()
        self.answer = threading.Event()
        self.asked = []

    def get_password(self, service, username):
        self.asked.append(("get", username))
        self.answer.wait(30)
        return super().get_password(service, username)

    def set_password(self, service, username, password):
        self.asked.append(("set", username))
        self.answer.wait(30)
        super().set_password(service, username, password)


@pytest.fixture
def hanging(monkeypatch):
    backend = Hanging()
    keyring.set_keyring(backend)
    monkeypatch.setattr(creds, "ANSWER_SECONDS", 0.3)
    creds.forget()
    yield backend
    backend.answer.set()                       # whatever still waits on it ends with the test
    creds.forget()


def _timed(fn, *args, **kwargs):
    start = time.monotonic()
    try:
        return fn(*args, **kwargs), time.monotonic() - start
    except Exception as e:  # noqa: BLE001 - the test looks at it
        return e, time.monotonic() - start


def test_a_keyring_that_doesnt_answer_fails_in_its_time_and_the_next_call_at_once(hanging):
    """Until Nov 2026 a read waited for the keyring's answer for as long as it took: before the window appeared, and
    on the event loop the window, the gateway and every podman call share."""
    hanging.store[(creds.SERVICE, "provider:NanoGPT")] = "sk-1"
    first, took = _timed(creds.get_secret, "provider", "NanoGPT")
    assert isinstance(first, creds.NotAnswering) and isinstance(first, creds.KeyringUnavailable)
    assert took < 1.5
    second, took = _timed(creds.get_secret, "provider", "Other")      # the first still waits: this one doesn't
    assert isinstance(second, creds.NotAnswering) and took < 0.1
    assert hanging.asked == [("get", "provider:NanoGPT")]
    hanging.answer.set()                       # the password given: the stuck call ends
    deadline = time.monotonic() + 5
    while creds._asker is not None and creds._asker.current is not None and time.monotonic() < deadline:
        time.sleep(0.01)
    # its late answer isn't used; the keyring is asked again, and answers
    assert ("provider", "NanoGPT") not in creds._known
    assert creds.get_secret("provider", "NanoGPT", again=True) == "sk-1"


def test_a_call_given_up_before_it_began_is_never_made_late(hanging):
    """A key the user was told wasn't saved mustn't be saved once the keyring answers after all."""
    stuck = threading.Thread(target=lambda: _timed(creds.get_secret, "provider", "A"))
    stuck.start()
    time.sleep(0.05)                           # the first call is being made, and waits
    out, _ = _timed(creds.set_secret, "provider", "B", "sk-b")      # queued behind it, then given up
    assert isinstance(out, creds.NotAnswering)
    stuck.join(5)
    hanging.answer.set()
    time.sleep(0.3)
    assert (creds.SERVICE, "provider:B") not in hanging.store
    assert ("set", "provider:B") not in hanging.asked


def test_a_read_that_failed_isnt_asked_again_at_every_redraw(memory_keyring, monkeypatch):
    """A redraw reads every key: a keyring that refuses was asked once for each, every time."""
    asked = []

    def refuse(*a):
        asked.append(a)
        raise RuntimeError("Failed to unlock the collection!")
    monkeypatch.setattr(memory_keyring, "get_password", refuse)
    for _ in range(5):
        with pytest.raises(creds.KeyringUnavailable, match="unlock"):
            creds.get_secret("provider", "NanoGPT")
    assert len(asked) == 1
    monkeypatch.setattr(creds, "FAILED_SECONDS", 0)                 # a few seconds on: asked again
    with pytest.raises(creds.KeyringUnavailable):
        creds.get_secret("provider", "NanoGPT")
    assert len(asked) == 2
    creds.retry()                                                   # Retry: at once
    monkeypatch.setattr(creds, "FAILED_SECONDS", 60)
    with pytest.raises(creds.KeyringUnavailable):
        creds.get_secret("provider", "NanoGPT")
    assert len(asked) == 3


def test_asking_whether_there_is_a_keyring_has_a_limit_too(monkeypatch):
    """Asking a Secret Service backend its priority asks D-Bus whether the service runs, at every redraw."""
    gate = threading.Event()

    class Slow(MemoryKeyring):
        @property
        def priority(self):
            gate.wait(30)
            return 1
    keyring.set_keyring(Slow())
    monkeypatch.setattr(creds, "ANSWER_SECONDS", 0.3)
    creds.forget()
    try:
        said, took = _timed(creds.backend_error)
        assert "didn't answer" in said and took < 1.5
        again, took = _timed(creds.backend_error)                     # said again, not asked again
        assert again == said and took < 0.1
    finally:
        gate.set()
        creds.forget()


def test_the_addresses_passwords_are_read_before_the_window_within_the_limit(hanging):
    """app.main reads them before the window and the tray appear: one keyring wait at most, not one per address."""
    cfg = config.Config(providers=[config.Provider(f"P{i}", f"https://p{i}.example/v1",
                                                   builder_url=f"https://p{i}.example/anthropic") for i in range(4)])
    out, took = _timed(config.take_passwords, cfg)
    assert out is False and took < 1.0


async def test_the_window_is_drawn_while_the_keyring_waits_for_its_password(env, monkeypatch):
    """The window's state reads every key, the backups' password and whether there is a keyring, on the event loop."""
    engine, _, _ = env
    backend = Hanging()
    keyring.set_keyring(backend)
    monkeypatch.setattr(creds, "ANSWER_SECONDS", 0.3)
    creds.forget()
    done: dict = {}
    try:
        worker = threading.Thread(target=lambda: done.setdefault("first", _timed(engine.snapshot)), daemon=True)
        worker.start()
        worker.join(5)
        assert "first" in done, "the state waited on the keyring"
        snap, took = done["first"]
        assert took < 1.5 and not snap["ready"] and "didn't answer" in snap["keyring_wait"]
        snap, took = _timed(engine.snapshot)
        assert took < 0.2
    finally:
        backend.answer.set()
        creds.forget()
