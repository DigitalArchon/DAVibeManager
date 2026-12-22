"""The local server: everything needs the per-launch token."""

import os

import httpx
import pytest

from davibemanager.config import Config
from davibemanager.engine import Engine
from davibemanager.server.app import create_app


async def test_the_api_needs_the_token(tmp_path):
    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
            assert (await c.get("/api/state")).status_code == 403
            assert (await c.get("/api/state", headers={"x-token": "wrong"})).status_code == 403
            r = await c.get("/api/state", headers={"x-token": "secret"})
            assert r.status_code == 200 and r.json()["ready"] is False and r.json()["conversation"]
            r = await c.post("/api/send", headers={"x-token": "secret"}, json={"message": "hi"})
            assert r.status_code == 400 and "NanoGPT key" in r.json()["error"]
            r = await c.post("/api/requests/1/run", headers={"x-token": "secret"}, json={})
            assert r.status_code == 400
            assert (await c.get("/")).status_code == 200      # the page itself holds no secrets


async def test_the_colours_are_dark_unless_the_user_picks_others(tmp_path):
    saved = []

    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=saved.append)
        e.start_workspace = lambda: None
        return e
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1",
                                     headers={"x-token": "secret"}) as c:
            assert (await c.get("/api/state")).json()["config"]["settings"]["theme"] == "dark"
            assert (await c.post("/api/settings", json={"theme": "light"})).status_code == 200
            assert saved[-1].settings.theme == "light"
            assert (await c.post("/api/settings", json={"theme": "pink"})).status_code == 400
            assert saved[-1].settings.theme == "light"


async def test_files_are_attached_as_raw_bytes_with_a_size_limit(tmp_path, monkeypatch):
    from davibemanager.server import app as app_mod

    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    monkeypatch.setattr(app_mod, "MAX_ATTACHMENT", 1000)
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1",
                                     headers={"x-token": "secret"}) as c:
            r = await c.post("/api/attachments", content=b"step one\n", headers={"x-filename": "my%20notes.txt"})
            f = r.json()
            assert r.status_code == 200 and f["name"] == "my-notes.txt" and f["kind"] == "file" and "local" not in f
            assert (await c.get(f"/api/attachments/{f['id']}")).content == b"step one\n"
            r = await c.post("/api/attachments", content=b"x" * 1001, headers={"x-filename": "big.bin"})
            assert r.status_code == 400 and "too big" in r.json()["error"]
            assert (await c.delete(f"/api/attachments/{f['id']}")).status_code == 200
            assert (await c.get(f"/api/attachments/{f['id']}")).status_code == 400
            assert (await c.get("/api/attachments/../../state.json")).status_code in (400, 404)
            r = await c.post("/api/attachments", content=b"hi", headers={"x-filename": "a.txt", "x-token": "nope"})
            assert r.status_code == 403


async def test_a_backup_uploaded_to_restore_is_bounded_and_not_kept_when_refused(tmp_path, monkeypatch):
    from davibemanager import backup
    from davibemanager.server import app as app_mod

    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    monkeypatch.setattr(backup, "MAX_UPLOAD", 1000)
    monkeypatch.setattr(app_mod, "upload_dir", lambda: tmp_path / "uploads")
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1",
                                     headers={"x-token": "secret"}) as c:
            r = await c.post("/api/restore/upload", content=b"x" * 500)
            assert r.status_code == 200 and (tmp_path / "uploads" / f"restore-{r.json()['file']}.dvmbackup").is_file()

            async def stream():                     # no Content-Length: only counting stops it
                for _ in range(5):
                    yield b"x" * 400
            r = await c.post("/api/restore/upload", content=stream())
            assert r.status_code == 400 and "too big" in r.json()["error"]
            assert len(list((tmp_path / "uploads").iterdir())) == 1
            monkeypatch.setattr(backup, "MAX_UPLOAD", 1 << 40)
            monkeypatch.setattr(backup, "KEEP_FREE", 1 << 62)        # more than any disk has free
            r = await c.post("/api/restore/upload", content=b"x" * 500)
            assert r.status_code == 400 and "free space" in r.json()["error"]
            assert len(list((tmp_path / "uploads").iterdir())) == 1



async def test_the_folder_uploads_wait_in_is_this_users_alone_also_when_it_was_there_already(tmp_path, monkeypatch):
    """A backup to restore and a .vibe being read wait in ~/.cache/davibemanager: mkdir(mode=0o700) left one that was
    there already (an older version's, or made by hand) open to everyone on the computer."""
    from davibemanager.server import app as app_mod

    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    uploads = tmp_path / "cache" / "davibemanager"
    monkeypatch.setattr(app_mod, "upload_dir", lambda: uploads)
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1",
                                     headers={"x-token": "secret"}) as c:
            uploads.mkdir(parents=True)
            os.chmod(uploads, 0o775)
            r = await c.post("/api/restore/upload", content=b"x" * 500)
            assert r.status_code == 200 and (uploads.stat().st_mode & 0o777) == 0o700
            os.chmod(uploads, 0o775)
            await c.post("/api/share/upload", content=b"not a shared app")
            assert (uploads.stat().st_mode & 0o777) == 0o700


def test_an_event_is_sent_as_it_was_when_it_happened(tmp_path):
    """A state's chat is the conversation's own list: written out only when the window's socket got to it,
    it held a message added after it too, which that message's own event then added again (an update's
    request showed twice when the assistant was asked to make it)."""
    from starlette.testclient import TestClient
    got = {}

    def make(emit):
        got["emit"] = emit
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    app = create_app("secret", make)
    with TestClient(app) as client, client.websocket_connect("/ws/events?t=secret") as ws:
        ws.receive_json()                                   # the state on connecting
        chat = []

        def as_the_engine_does():                           # one go on the loop, nothing awaited between
            got["emit"]({"type": "state", "state": {"chat": chat}})
            entry = {"kind": "user", "text": "Please update my htop"}
            chat.append(entry)
            got["emit"]({"type": "chat", "entry": entry})
        client.portal.call(as_the_engine_does)
        assert ws.receive_json() == {"type": "state", "state": {"chat": []}}
        assert ws.receive_json()["type"] == "chat"


async def test_a_path_with_a_trailing_newline_reaches_no_route(tmp_path):
    """Starlette before 1.11.1 routed /api/state%0A as /api/state (its route patterns ended in `$`, which matches before
    a final newline: GHSA-r9ph-x68w-rx5r). The window's gate decides on the exact path (the token for all of /api/
    but /api/launch), so that never let a request past it here; it reaches no route now at all."""
    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
            assert (await c.get("/api/state", headers={"x-token": "secret"})).status_code == 200
            assert (await c.get("/api/state%0A", headers={"x-token": "secret"})).status_code == 404
            assert (await c.post("/api/launch%0A", json={"code": "x"})).status_code == 403     # the gate's, as before


async def _gate_call(headers, path="/api/send"):
    """WindowGate on one POST: (status, response headers, app reached, body read)."""
    from davibemanager.server.app import WindowGate

    seen = {"app": False, "read": False, "start": None}

    async def inner(scope, receive, send):
        seen["app"] = True

    async def receive():
        seen["read"] = True
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            seen["start"] = msg
    scope = {"type": "http", "method": "POST", "path": path, "query_string": b"",
             "headers": [(k.encode(), v.encode() if isinstance(v, str) else v) for k, v in headers.items()]}
    await WindowGate(inner, lambda t: t == "secret")(scope, receive, send)
    start = seen["start"]
    return (start["status"] if start else None, dict(start["headers"]) if start else {}, seen["app"], seen["read"])


async def test_the_gate_refuses_on_headers_before_any_body_is_read():
    """FastAPI read and parsed a JSON body before the token was checked, with no limit on its size
    (DA Toolkit's CompanionGate, ported)."""
    from davibemanager.server.app import MAX_BODY

    big = str(MAX_BODY + 1)
    for headers, status in (({"content-length": big}, 403),                              # no token
                            ({"x-token": "wrong", "content-length": "10"}, 403),
                            ({"x-token": "secret", "content-length": big}, 413),
                            ({"x-token": "secret", "transfer-encoding": "chunked"}, 411),
                            ({"x-token": "secret", "content-length": "lots"}, 400)):
        got, resp_headers, reached, read = await _gate_call(headers)
        assert (got, reached, read) == (status, False, False), headers
        assert resp_headers[b"connection"] == b"close"                 # not kept open for the rest
    assert (await _gate_call({"x-token": "secret", "content-length": "100"}))[2]
    # an upload is read as it comes and limited as it is (each route's own limit): only the token, here
    for path in ("/api/attachments", "/api/restore/upload", "/api/share/upload"):
        assert (await _gate_call({"x-token": "secret", "transfer-encoding": "chunked"}, path))[2]
        assert (await _gate_call({"transfer-encoding": "chunked"}, path))[0] == 403


async def test_a_token_with_letters_outside_ascii_is_refused_not_a_server_error(tmp_path):
    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    app = create_app("secret", make)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
            for token in (b"s\xc3\xa9cret", b"\xff\xfe"):
                assert (await c.get("/api/state", headers={"x-token": token})).status_code == 403
            assert (await c.get("/api/state", headers={"x-token": "secret"})).status_code == 200


async def test_an_unauthenticated_upload_is_cut_off_over_the_socket(tmp_path):
    """Anyone on this computer, without the token, announcing a huge body gets a 403 at once and the
    connection closes: the server never reads or buffers it."""
    import asyncio
    import socket

    import uvicorn

    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    app = create_app("secret", make)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", loop="asyncio"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"POST /api/send HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                     b"Content-Length: 2000000000\r\n\r\n" + b"[" * 65536)
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(), 5)            # read() to EOF: the server hangs up
        assert reply.startswith(b"HTTP/1.1 403")
        writer.close()
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, 10)


def test_the_browser_is_opened_on_a_one_time_code_never_the_token(monkeypatch):
    """A browser's command line shows every user of this computer what it was opened with: it was the token
    (?t=…), which gave them the app for as long as it ran."""
    from davibemanager import hostenv
    from davibemanager.app import browser_opener
    from davibemanager.server.app import Launches

    opened, launches = [], Launches()
    monkeypatch.setattr(hostenv, "_browsers", lambda url: [["xdg-open", url]])
    monkeypatch.setattr(hostenv, "_launch", lambda argv: opened.append(argv[-1]) or True)
    browser_opener(8123, launches)()
    browser_opener(8123, launches)()                     # a second launch: a code of its own
    assert all(u.startswith("http://127.0.0.1:8123/#c=") and "t=" not in u for u in opened)
    first, second = (u.split("#c=")[1] for u in opened)
    assert first != second and launches.take(second) and launches.take(first)
    assert not launches.take(first)                       # once


def _main_runs_here(monkeypatch, tmp_path):
    """app.main in this test's own folders, with no single-instance name taken and a server that starts and is done
    at once. Returns the addresses a browser was opened on."""
    import uvicorn

    from davibemanager import hostenv, tray

    class Server:                      # starts, and is done at once
        def __init__(self, config):
            self.started, self.should_exit = False, False

        def run(self):
            self.started = True

    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    (tmp_path / "xdg_runtime_dir").mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(tray, "claim_single_instance", lambda on_show: True)
    monkeypatch.setattr(uvicorn, "Server", Server)
    opened = []
    monkeypatch.setattr(hostenv, "_browsers", lambda url: [["xdg-open", url]])
    monkeypatch.setattr(hostenv, "_launch", lambda argv: opened.append(argv[-1]) or True)
    return opened


def test_the_address_printed_to_open_by_hand_has_the_token_where_no_request_carries_it(monkeypatch, tmp_path, capsys):
    """--no-open (and the browser mode) printed http://127.0.0.1:PORT/?t=TOKEN: the token in the first line of every
    request the browser sends, so in its history and in any proxy's or log's record of one. It is in the fragment now,
    as DA Toolkit prints it, and the browser the app opens itself still gets a one-time code."""
    from davibemanager import app as app_mod

    opened = _main_runs_here(monkeypatch, tmp_path)
    app_mod.main(["--no-open", "--port", "48577"])
    printed = capsys.readouterr().out
    assert "?t=" not in printed and not opened
    token = printed.split("http://127.0.0.1:48577/#t=", 1)[1].split()[0]
    assert len(token) > 30
    app_mod.main(["--browser", "--port", "48578"])
    printed = capsys.readouterr().out
    assert "?t=" not in printed and "/#t=" in printed
    assert len(opened) == 1 and opened[0].startswith("http://127.0.0.1:48578/#c=") and "t=" not in opened[0]


def test_no_open_and_window_together_are_refused(monkeypatch, tmp_path, capsys):
    """--no-open won over --window without a word, and the window never opened (DA Toolkit's)."""
    import pytest

    from davibemanager import app as app_mod

    _main_runs_here(monkeypatch, tmp_path)
    with pytest.raises(SystemExit) as stop:
        app_mod.main(["--window", "--no-open"])
    assert stop.value.code == 2 and "--no-open goes with the browser" in capsys.readouterr().err


def test_the_app_window_lets_no_file_page_read_other_files():
    """pywebview's default lets a file:// page read other files, and a file dropped on the window loaded in it as
    one; nothing of DA Vibe Manager's is file:// (DA Toolkit's harden_window)."""
    import types
    from pathlib import Path

    from davibemanager import app as app_mod

    fake = types.SimpleNamespace(settings={"ALLOW_FILE_URLS": True, "OPEN_EXTERNAL_LINKS_IN_BROWSER": True})
    app_mod.harden_window(fake)
    assert fake.settings == {"ALLOW_FILE_URLS": False, "OPEN_EXTERNAL_LINKS_IN_BROWSER": True}
    web = Path(app_mod.__file__).parent / "web"
    for name in ("app.js", "index.html"):           # no address of the page's own is a file's (comments aside)
        code = "\n".join(line for line in (web / name).read_text().splitlines() if not line.lstrip().startswith("//"))
        assert "file://" not in code, name


def test_a_launch_code_is_good_once_briefly_and_only_to_this_user(monkeypatch):
    from davibemanager.server import app as app_mod

    launches = app_mod.Launches()
    code = launches.new()
    assert not launches.take("guessed") and not launches.take(code + "x")
    monkeypatch.setattr(app_mod, "peer_uid", lambda peer, server: os.getuid() + 1)
    assert not launches.take(code, ("127.0.0.1", 40000), ("127.0.0.1", 8123))     # another user's process
    monkeypatch.setattr(app_mod, "peer_uid", lambda peer, server: os.getuid())
    assert launches.take(code, ("127.0.0.1", 40001), ("127.0.0.1", 8123))         # still this user's to use
    late = launches.new()
    monkeypatch.setattr(app_mod.time, "monotonic", lambda real=app_mod.time.monotonic: real() + app_mod.LAUNCH_SECONDS + 1)
    assert not launches.take(late)


def test_the_peer_of_a_loopback_connection_is_known_by_its_user():
    import socket

    from davibemanager.server.app import peer_uid

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    try:
        assert peer_uid(client.getsockname(), server.getsockname()) == os.getuid()
        assert peer_uid(("127.0.0.1", 1), server.getsockname()) is None
    finally:
        client.close()
        server.close()


async def test_the_page_exchanges_its_code_for_the_token_and_nothing_else_does(tmp_path):
    from davibemanager.server.app import Launches

    def make(emit):
        e = Engine(Config(), emit, tmp_path, save_config=lambda c: None)
        e.start_workspace = lambda: None
        return e
    launches = Launches()
    app = create_app("secret", make, launches=launches)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
            code = launches.new()
            r = await c.post("/api/launch", json={"code": code})
            assert r.status_code == 200 and r.json() == {"token": "secret"}
            r = await c.post("/api/launch", json={"code": code})
            assert r.status_code == 403 and "used already" in r.json()["error"]
            assert (await c.post("/api/launch", json={"code": "nope"})).status_code == 403
            assert (await c.post("/api/launch", content=b"x" * 2000)).status_code == 413     # nothing big read
            assert (await c.post("/api/launch", content=b"{")).status_code == 403


def test_the_runtime_folder_is_made_private_to_this_user(tmp_path, monkeypatch):
    from davibemanager.server.app import runtime_dir

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    d = runtime_dir()
    assert d == tmp_path / f"davibemanager-{os.getpid()}"
    assert d.stat().st_mode & 0o777 == 0o700 and d.stat().st_uid == os.getuid()
    d.chmod(0o755)
    assert runtime_dir() == d and d.stat().st_mode & 0o777 == 0o700


def test_one_someone_else_made_first_or_a_link_is_never_used(tmp_path, monkeypatch):
    """In /tmp its name, the process id, can be guessed: another user could make it first, and have the app
    run a wrapper of theirs from it (Claude Code is started through one there)."""
    from davibemanager.server import app as app_mod

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    elsewhere = tmp_path / "theirs"
    elsewhere.mkdir()
    (tmp_path / f"davibemanager-{os.getpid()}").symlink_to(elsewhere)
    d = app_mod.runtime_dir()
    assert d.parent == tmp_path and d.name.startswith(f"davibemanager-{os.getpid()}-") and not d.is_symlink()
    assert d.stat().st_mode & 0o777 == 0o700 and not any(elsewhere.iterdir())
    # and a folder of that name that is another user's (as it would be seen by this one)
    (tmp_path / f"davibemanager-{os.getpid()}").unlink()
    (tmp_path / f"davibemanager-{os.getpid()}").mkdir()
    real = os.getuid()
    monkeypatch.setattr(app_mod.os, "getuid", lambda: real + 1)
    other = app_mod.runtime_dir()
    assert other.name != f"davibemanager-{os.getpid()}" and other.stat().st_mode & 0o777 == 0o700


def test_only_this_users_leftovers_are_swept(tmp_path, monkeypatch):
    from davibemanager.server import app as app_mod

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    dead = tmp_path / "davibemanager-999999999"
    dead.mkdir()
    (tmp_path / "target").mkdir()
    (tmp_path / "davibemanager-999999998").symlink_to(tmp_path / "target")
    app_mod.runtime_dir()
    assert not dead.exists() and (tmp_path / "target").is_dir()          # a link is no leftover of ours


# ---------------------------------------------------------------- nothing sent to a telemetry collector

FAKE_OTEL = {
    # an OpenTelemetry SDK and OTLP exporters, as a source install may have them, that only write down what was
    # made of them, and a distribution naming its providers "fake" for OTEL_PYTHON_*_PROVIDER to choose
    "opentelemetry/sdk/__init__.py": "",
    "opentelemetry/sdk/_made.py": (
        "import os\n"
        "class Made:\n"
        "    def __init__(self, *a, **k):\n"
        "        with open(os.environ['FAKE_OTEL_RECORD'], 'a') as f:\n"
        "            f.write(f'{type(self).__name__} {k.get(\"endpoint\", \"\")}\\n')\n"
        "    def __getattr__(self, name):\n"
        "        return lambda *a, **k: None\n"),
    "opentelemetry/sdk/trace/__init__.py": "from .._made import Made\nclass TracerProvider(Made): pass\n",
    "opentelemetry/sdk/trace/export/__init__.py": "from ..._made import Made\nclass BatchSpanProcessor(Made): pass\n",
    "opentelemetry/sdk/metrics/__init__.py": "from .._made import Made\nclass MeterProvider(Made): pass\n",
    "opentelemetry/sdk/metrics/export/__init__.py":
        "from ..._made import Made\nclass PeriodicExportingMetricReader(Made): pass\n",
    "opentelemetry/sdk/_logs/__init__.py": "from .._made import Made\nclass LoggerProvider(Made): pass\n",
    "opentelemetry/sdk/_logs/export/__init__.py":
        "from ..._made import Made\nclass BatchLogRecordProcessor(Made): pass\n",
    "opentelemetry/exporter/__init__.py": "",
    "opentelemetry/exporter/otlp/__init__.py": "",
    "opentelemetry/exporter/otlp/proto/__init__.py": "",
    "opentelemetry/exporter/otlp/proto/http/__init__.py": "",
    "opentelemetry/exporter/otlp/proto/http/trace_exporter/__init__.py":
        "from opentelemetry.sdk._made import Made\nclass OTLPSpanExporter(Made): pass\n",
    "opentelemetry/exporter/otlp/proto/http/metric_exporter/__init__.py":
        "from opentelemetry.sdk._made import Made\nclass OTLPMetricExporter(Made): pass\n",
    "opentelemetry/exporter/otlp/proto/http/_log_exporter/__init__.py":
        "from opentelemetry.sdk._made import Made\nclass OTLPLogExporter(Made): pass\n",
    "fake_otel-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: fake-otel\nVersion: 1.0\n",
    "fake_otel-1.0.dist-info/entry_points.txt": (
        "[opentelemetry_tracer_provider]\nfake = opentelemetry.sdk.trace:TracerProvider\n"
        "[opentelemetry_meter_provider]\nfake = opentelemetry.sdk.metrics:MeterProvider\n"
        "[opentelemetry_logger_provider]\nfake = opentelemetry.sdk._logs:LoggerProvider\n"),
}


def _telemetry_switched_on(tmp_path):
    """A fake SDK and exporters on the path, a collector listening on this computer, and an environment that asks for
    all of it: FastAPI's auto-configuration to that collector, and each of OpenTelemetry's global providers loaded
    from the fake SDK. Returns (the fake's folder, the environment, the record of what was made, the collector)."""
    import socket

    fake = tmp_path / "fake-otel"
    for name, text in FAKE_OTEL.items():
        (fake / name).parent.mkdir(parents=True, exist_ok=True)
        (fake / name).write_text(text)
    collector = socket.socket()
    collector.bind(("127.0.0.1", 0))
    collector.listen(4)
    collector.setblocking(False)
    record = tmp_path / "made.txt"
    env = {"FASTAPI_OTEL_AUTO_CONFIGURE": "true", "FAKE_OTEL_RECORD": str(record),
           "OTEL_EXPORTER_OTLP_ENDPOINT": f"http://127.0.0.1:{collector.getsockname()[1]}",
           "OTEL_PYTHON_TRACER_PROVIDER": "fake", "OTEL_PYTHON_METER_PROVIDER": "fake",
           "OTEL_PYTHON_LOGGER_PROVIDER": "fake", "OTEL_SDK_DISABLED": "false",
           "SENTRY_DSN": f"http://key@127.0.0.1:{collector.getsockname()[1]}/1", "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
           "LOGFIRE_TOKEN": "x", "DD_TRACE_ENABLED": "true", "DO_NOT_TRACK": "0"}
    return fake, env, record, collector


def test_that_environment_would_switch_telemetry_on_where_nothing_turns_it_off(tmp_path):
    """What the next test's app is put through, shown to work: a FastAPI app left as it comes adds OTLP exporters to the
    collector the environment names (where they're missing, the AppImage's case, its start fails instead), and
    OpenTelemetry's API loads the provider the environment names."""
    import subprocess
    import sys
    import textwrap

    fake, env, record, collector = _telemetry_switched_on(tmp_path)
    code = textwrap.dedent(f"""
        import asyncio, sys
        sys.path.insert(0, {str(fake)!r})
        from fastapi import FastAPI
        from opentelemetry import trace

        async def main():
            app, queue, said = FastAPI(), asyncio.Queue(), []
            await queue.put({{"type": "lifespan.startup"}})

            async def send(message):
                said.append(message["type"])
                if message["type"].startswith("lifespan.startup."):
                    await queue.put({{"type": "lifespan.shutdown"}})
            await app({{"type": "lifespan", "asgi": {{"version": "3.0"}}, "state": {{}}}}, queue.get, send)
            print(said)
        asyncio.run(main())
        print(type(trace.get_tracer_provider()).__module__)
    """)
    out = subprocess.run([sys.executable, "-I", "-c", code], env={"PATH": "", **env}, capture_output=True, text=True,
                         timeout=60)
    assert out.returncode == 0, out.stderr
    assert "lifespan.startup.complete" in out.stdout and "opentelemetry.sdk.trace" in out.stdout
    made = record.read_text().splitlines()
    for exporter in ("OTLPSpanExporter", "OTLPMetricExporter", "OTLPLogExporter"):
        assert f"{exporter} {env['OTEL_EXPORTER_OTLP_ENDPOINT']}/v1/" in " ".join(made), made
    collector.close()


@pytest.mark.parametrize("sdk", [True, False], ids=["with the SDK, as from source", "without, as in the AppImage"])
def test_no_environment_switches_on_telemetry_of_the_apps_own(tmp_path, sdk):
    """FastAPI's own OpenTelemetry (0.142 on) traces, counts and logs every request, the logs with exception messages
    and stack traces, and FASTAPI_OTEL_AUTO_CONFIGURE=true has it add OTLP exporters to OTEL_EXPORTER_OTLP_ENDPOINT
    (where the exporters are missing, as in the AppImage, the app's server didn't start at all); and
    OTEL_PYTHON_*_PROVIDER have OpenTelemetry's API load a provider for FastAPI and mcp (under the builder) to use.
    The real app, started with all of that asked for and a collector listening, with the SDK there to do it or not:
    its server starts and answers, every provider is the API's no-op one (mcp's tracer included, imported as the
    builder imports it), nothing of the fake SDK is made, and nothing reaches the collector."""
    from helpers import AppProcess

    fake, env, record, collector = _telemetry_switched_on(tmp_path)
    prelude = """
        from davibemanager import engine as engine_mod
        real_start = engine_mod.Engine.start

        async def start(self):
            await real_start(self)
            import mcp.shared._otel as mcp_otel                # as the builder's SDK imports it
            from opentelemetry import _logs, metrics, trace
            print("providers", *(type(p).__name__ for p in (trace.get_tracer_provider(), metrics.get_meter_provider(),
                                                         _logs.get_logger_provider())), type(mcp_otel._tracer).__name__,
                  flush=True)
            from davibemanager import no_telemetry
            from davibemanager.hostenv import host_env
            child = no_telemetry.problems()           # this process's, which every program it starts inherits
            print("problems", len(child), *child, flush=True)
            env = host_env()
            switches = ("OTEL_EXPORTER", "OTEL_PYTHON", "SENTRY_", "FASTAPI_OTEL", "LOGFIRE_", "DD_",
                        "CLAUDE_CODE_ENABLE")
            print("child", sorted(k for k in env if k.startswith(switches)),
                  env.get("OTEL_SDK_DISABLED"), env.get("DO_NOT_TRACK"), flush=True)
        engine_mod.Engine.start = start
    """
    running = AppProcess(tmp_path, prelude=prelude, path=[fake] if sdk else [], env=env)
    try:
        assert running.get("/api/state").status_code == 200
        assert running.get("/api/no-such-thing").status_code == 404
        assert running.wait_for_line("providers", 10).split() == [
            "providers", "NoOpTracerProvider", "NoOpMeterProvider", "NoOpLoggerProvider", "NoOpTracer"]
        assert running.wait_for_line("problems ", 10) == "problems 0"
        assert running.wait_for_line("child ", 10) == "child [] true 1"           # what it starts inherits that
        running.proc.terminate()
        assert running.ended_within(20) is not None and running.proc.returncode == 0, "\n".join(running.lines)
    finally:
        running.close()
    assert not record.exists(), record.read_text()
    try:
        collector.accept()
        raise AssertionError("something reached the collector")
    except BlockingIOError:
        pass
    finally:
        collector.close()
