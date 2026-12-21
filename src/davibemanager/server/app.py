"""Local HTTP/WebSocket server for the window, bound to 127.0.0.1 and gated by a per-launch token."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable
from urllib.parse import unquote

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.routing import APIRoute

from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers

from .. import backup as backup_mod
from .. import config as config_mod
from .. import creds
from .. import delivery as delivery_mod
from .. import folders
from .. import share as share_mod
from ..engine import MAX_ATTACHMENT, Engine, UserError
from ..hostenv import host_env
from ..llm.secure_http import loads
from ..workspace.podman import PodmanError

WEB_DIR = Path(__file__).resolve().parents[1] / "web"
# FastAPI's own OpenTelemetry (0.142 on): spans, metrics and logs of every request, the logs with exception messages
# and stack traces, and, where the environment says FASTAPI_OTEL_AUTO_CONFIGURE=true (with 0.142, even where it
# says nothing), OTLP exporters to OTEL_EXPORTER_OTLP_ENDPOINT. All of it off: the app's requests carry what is on
# the user's screen, and nothing of the app's own goes anywhere but where the user sends it (app.no_telemetry)
TELEMETRY_OFF = {"auto_configure": False, "tracing": False, "metrics": False, "logs": False, "operation_spans": False}
# the most a request's body may hold, said before it is read; the uploads (STREAMED) are read as they come
# and limited as they are: a file attached (MAX_ATTACHMENT), a backup to restore, a shared app
MAX_BODY = 16 << 20
STREAMED = frozenset({"/api/attachments", "/api/restore/upload", "/api/share/upload"})


# A browser is opened with a one-time code, never the token (app.py open_in_browser): this long to be used
LAUNCH_SECONDS = 120


def peer_uid(peer: tuple | None, server: tuple | None) -> int | None:
    """The user whose socket at `peer` is connected to `server` on this computer (a loopback TCP
    connection), as the kernel's table of TCP sockets has it; None where that can't be said."""
    if not peer or not server or not all(isinstance(at[1], int) for at in (peer, server)):
        return None

    def written(host: str, port: int) -> str:
        try:
            raw = socket.inet_aton(host)
        except OSError:
            return ""
        return f"{(raw[::-1] if sys.byteorder == 'little' else raw).hex().upper()}:{port:04X}"
    local, remote = written(peer[0], peer[1]), written(server[0], server[1])
    try:
        with open("/proc/net/tcp", encoding="ascii") as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) > 7 and fields[1] == local and fields[2] == remote:
            return int(fields[7])
    return None


class Launches:
    """The one-time codes the browser is opened with (http://127.0.0.1:PORT/#c=CODE), each exchanged once
    for the window's token (POST /api/launch). A browser's command line shows every user of this computer
    what it was opened with, and the token in it gave another user the app for as long as it ran (Nov 2026:
    it was ?t=TOKEN). A code is good once, for LAUNCH_SECONDS, and only to a process of this user's: one
    taken first by anyone else would be refused."""

    def __init__(self) -> None:
        self._codes: dict[str, float] = {}

    def new(self) -> str:
        code = secrets.token_urlsafe(24)
        now = time.monotonic()
        self._codes = {c: at for c, at in self._codes.items() if now - at < LAUNCH_SECONDS}
        self._codes[code] = now
        return code

    def take(self, code: str, peer: tuple | None = None, server: tuple | None = None) -> bool:
        """Whether `code` is one given out, not used yet, still current, and asked for by this user."""
        found = next((c for c in self._codes if hmac.compare_digest(c.encode(), str(code).encode("utf-8", "replace"))), None)
        if found is None:
            return False
        uid = peer_uid(peer, server)
        if uid is not None and uid != os.getuid():
            return False                    # another user's process: refused, and the code stands for this one's
        at = self._codes.pop(found)
        return time.monotonic() - at < LAUNCH_SECONDS


class WindowGate:
    """ASGI middleware in front of the window's app (DA Toolkit's CompanionGate, ff33bf1, Nov 2026).
    FastAPI reads and parses a JSON body before it runs dependencies, where the token was checked, and
    nothing limited its size: any process on this computer (another user's too) could make the app buffer
    and parse any amount without the token, holding up the event loop the window, the gateway and the
    assistant share. An /api/ request is refused here on its headers alone: no valid token, or, but for
    the uploads, no stated length or one over MAX_BODY. The connection is closed rather than read on."""

    def __init__(self, app, check: Callable[[str | None], bool]):
        self.app = app
        self.check = check

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith("/api/"):
            refusal = self._refusal(scope["path"], Headers(scope=scope))
            if refusal:
                status, why = refusal
                await JSONResponse({"error": why}, status, headers={"connection": "close"})(scope, receive, send)
                return
        await self.app(scope, receive, send)

    def _refusal(self, path: str, headers: Headers) -> tuple[int, str] | None:
        if path == "/api/launch":           # the one request without the token: it exchanges a launch code for it
            try:
                return (413, "request too large") if int(headers.get("content-length") or 0) > 1024 else None
            except ValueError:
                return 400, "bad Content-Length"
        if not self.check(headers.get("x-token")):
            return 403, "bad token"
        if path in STREAMED:
            return None
        if "transfer-encoding" in headers:   # chunked: no length to check before reading
            return 411, "a Content-Length is required"
        try:
            length = int(headers.get("content-length") or 0)
        except ValueError:
            return 400, "bad Content-Length"
        if length > MAX_BODY:
            return 413, "request too large"
        return None


def upload_dir() -> Path:
    """Where a backup the user uploads to restore waits (outside the data folder a restore replaces), and a .vibe
    while it is read. Made this user's alone by `_upload_folder` whenever something is put there."""
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base) / "davibemanager"


def _upload_folder() -> Path:
    """upload_dir(), this user's alone: made 0700, and made so again if it was there already open to others (mkdir
    leaves a folder it didn't make as it is: one an older version, another program or the user made took the
    umask's), as the settings, data and state folders are at every start (config.private_folder)."""
    return config_mod.private_folder(upload_dir())


class BoundedRequest(Request):
    """A request whose JSON body is read as JSON from outside is, everywhere (llm/secure_http.loads):
    nested more than MAX_NESTING levels deep it is refused, a 400, before any of it is used. Python's
    parser alone went to about a thousand levels, and a body past that raised a RecursionError. (DA
    Toolkit's server/app.py, the standard every DA app keeps, Nov 2026.)"""

    async def json(self):
        if not hasattr(self, "_json"):
            self._json = loads(await self.body())
        return self._json


class BoundedRoute(APIRoute):
    """Every route's request as a BoundedRequest, FastAPI's own reading of a body included (it reads
    one through `Request.json`, and answers 400 to what that refuses)."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def bounded(request: Request):
            return await handler(BoundedRequest(request.scope, request.receive))
        return bounded


def create_app(token: str, make_engine: Callable[[Callable[[dict], None]], Engine],
               desktop=None, on_quit: Callable[[], None] | None = None, launches: Launches | None = None) -> FastAPI:
    """The window's app, for 127.0.0.1 only. `desktop` (app.Desktop, only in the app window)
    serves the clipboard and hides the window. `on_quit` ends the process (POST /api/quit).
    `launches`: the one-time codes a browser is opened with, exchanged for the token (POST /api/launch)."""
    listeners: set[asyncio.Queue] = set()
    loops: list[asyncio.AbstractEventLoop] = []

    def emit(event: dict) -> None:
        try:
            asyncio.get_running_loop()
        except RuntimeError:                    # from a worker thread (asyncio.to_thread): onto the loop
            if loops:
                loops[0].call_soon_threadsafe(emit, event)
            return
        if listeners:
            # written out now, as it is: a snapshot holds the chat itself, and written when it was sent it
            # also held a message added after it, which that message's own event then added again (shown twice)
            text = json.dumps(event, default=str)
            for q in list(listeners):
                q.put_nowait(text)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # backups uploaded to restore and never restored: possibly GBs each, kept a day
        for old in upload_dir().glob(f"restore-*{backup_mod.SUFFIX}") if upload_dir().is_dir() else []:
            if time.time() - old.stat().st_mtime > 86400:
                old.unlink(missing_ok=True)
        loops.append(asyncio.get_running_loop())
        app.state.engine = make_engine(emit)
        await app.state.engine.start()
        try:
            yield
        finally:
            await app.state.engine.stop()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, telemetry=TELEMETRY_OFF)
    app.router.route_class = BoundedRoute     # every body read as JSON from outside is (`BoundedRequest`)

    def check(t: str | None) -> bool:
        # as bytes: compare_digest raises on a str with anything but ASCII in it (a 500, not a 403)
        return t is not None and hmac.compare_digest(t.encode("utf-8", "surrogateescape"), token.encode())

    app.add_middleware(WindowGate, check=check)

    def auth(request: Request) -> Engine:
        if not check(request.headers.get("x-token")):
            raise HTTPException(403, "bad token")
        return request.app.state.engine

    async def user_error(_: Request, exc: Exception):
        return JSONResponse({"error": str(exc)}, status_code=400)

    async def key_error(_: Request, exc: KeyError):
        return JSONResponse({"error": f"Not found: {exc.args[0] if exc.args else exc}"}, status_code=400)

    app.add_exception_handler(UserError, user_error)
    app.add_exception_handler(PodmanError, user_error)
    app.add_exception_handler(KeyError, key_error)

    @app.post("/api/launch")
    async def launch(request: Request):
        """The token, once, for the one-time code a browser was opened with (Launches)."""
        try:
            code = str((await request.json()).get("code") or "")
        except (ValueError, AttributeError):
            code = ""
        client = request.client
        if launches is None or not launches.take(code, (client.host, client.port) if client else None,
                                                 request.scope.get("server")):
            return JSONResponse({"error": "This link has been used already, or is too old. Open DA Vibe Manager "
                                          "again from its menu entry: it opens a new one."}, status_code=403)
        return {"token": token}

    @app.get("/")
    async def index():
        return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-store"})

    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    # ------------------------------------------------------------ the window

    if desktop is not None:
        @app.get("/api/desktop/clipboard")
        async def desktop_clip_get(e: Engine = Depends(auth)):
            return {"text": await asyncio.to_thread(desktop.clipboard_get)}

        @app.post("/api/desktop/clipboard")
        async def desktop_clip_set(body: dict, e: Engine = Depends(auth)):
            await asyncio.to_thread(desktop.clipboard_set, str(body.get("text", "")))
            return {"ok": True}

        @app.post("/api/desktop/hide")
        async def desktop_hide(e: Engine = Depends(auth)):
            desktop.hide()
            return {"ok": True}

    if on_quit is not None:
        @app.post("/api/quit")
        async def quit_app(e: Engine = Depends(auth)):
            asyncio.get_running_loop().call_later(0.3, on_quit)  # let this reply reach the page first
            return {"ok": True}

    # ------------------------------------------------------------ setup and settings

    @app.get("/api/state")
    async def state(e: Engine = Depends(auth)):
        return e.snapshot()

    # The user's own doing (creds.users_own): a locked keyring is asked for its password here, and nowhere the app
    # asks by itself (the start, the wait for the keyring, a redraw, a backup made on schedule).

    @app.post("/api/keyring/retry")
    async def keyring_retry(e: Engine = Depends(auth)):
        with creds.users_own():
            await asyncio.to_thread(e.ask_keyring_again)       # its prompt raised, if locked: off the loop
        e.retry_keyring()
        return {"ok": True}

    @app.post("/api/setup")
    async def setup(body: dict, e: Engine = Depends(auth)):
        with creds.users_own():
            await e.quick_setup(str(body.get("api_key", "")))
        return {"ok": True}

    @app.post("/api/providers")
    async def save_provider(body: dict, e: Engine = Depends(auth)):
        with creds.users_own():
            e.save_provider(body.get("provider", {}), body.get("api_key") or None, body.get("original_name"),
                            is_new=body.get("new") is True)
        return {"ok": True}

    @app.delete("/api/providers/{name}")
    async def delete_provider(name: str, e: Engine = Depends(auth)):
        with creds.users_own():
            e.delete_provider(name)
        return {"ok": True}

    @app.get("/api/models")
    async def models(provider: str, refresh: bool = False, e: Engine = Depends(auth)):
        return {"models": await e.list_models(provider, refresh)}

    @app.get("/api/models/hosts")
    async def model_hosts(model: str, refresh: bool = False, e: Engine = Depends(auth)):
        """The hosts NanoGPT runs a model on, with its figures for each (Settings → Which host)."""
        return await e.model_hosts(model, refresh)

    @app.post("/api/models/route")
    async def model_route(body: dict, e: Engine = Depends(auth)):
        return {"route": await e.set_model_route(str(body.get("model") or ""), body.get("route") or {})}

    @app.get("/api/about-computer")
    async def about_computer(parts: str = "", e: Engine = Depends(auth)):
        """What the assistant would be told with these parts on (Settings shows it)."""
        return {"text": await asyncio.to_thread(e.about_computer, [p for p in parts.split(",") if p])}

    @app.post("/api/settings")
    async def save_settings(body: dict, e: Engine = Depends(auth)):
        await e.save_settings_async(body)       # its folders asked off the loop, with a limit
        if any(k in body for k in ("container_memory", "container_cpus", "container_pids")):
            return {"ok": True, "limits": await e.apply_limits()}     # "now", or "next start"
        return {"ok": True}

    # ------------------------------------------------------------ the conversation

    @app.post("/api/send")
    async def send(body: dict, e: Engine = Depends(auth)):
        ids = body.get("attachments") or []
        await e.send_with_files(str(body.get("message", "")), [str(i) for i in ids] if isinstance(ids, list) else [])
        return {"ok": True}

    @app.post("/api/attachments")
    async def attach(request: Request, e: Engine = Depends(auth)):
        """A file the user attached: the raw bytes, its name in X-Filename (URI-encoded)."""
        name = unquote(request.headers.get("x-filename", ""))[:200]
        if int(request.headers.get("content-length") or 0) > MAX_ATTACHMENT:
            raise UserError(f"{name or 'That file'} is over {MAX_ATTACHMENT >> 20} MB: too big to attach.")
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_ATTACHMENT:
                raise UserError(f"{name or 'That file'} is over {MAX_ATTACHMENT >> 20} MB: too big to attach.")
        return await e.attach(name, bytes(data))

    @app.delete("/api/attachments/{aid}")
    async def unattach(aid: str, e: Engine = Depends(auth)):
        e.unattach(aid)
        return {"ok": True}

    @app.get("/api/attachments/{aid}")
    async def attachment(aid: str, e: Engine = Depends(auth)):
        return FileResponse(e.attachment_file(aid), headers={"Cache-Control": "no-store"})

    @app.post("/api/stop")
    async def stop(e: Engine = Depends(auth)):
        e.stop_turn()
        return {"ok": True}

    @app.get("/api/chats")
    async def chats(e: Engine = Depends(auth)):
        return {"chats": e.list_chats()}

    @app.post("/api/chats/new")
    async def new_chat(body: dict | None = None, e: Engine = Depends(auth)):
        body = body or {}
        await e.new_chat(str(body.get("mode") or ""), str(body.get("app") or ""), str(body.get("app_name") or ""),
                         remake=bool(body.get("remake")))
        return {"ok": True}

    @app.post("/api/chats/open")
    async def open_chat(body: dict, e: Engine = Depends(auth)):
        await e.open_chat(str(body.get("id", "")))
        return {"ok": True}

    @app.post("/api/chats/delete")
    async def delete_chats(body: dict, e: Engine = Depends(auth)):
        return await e.delete_chats([str(i) for i in body.get("ids", [])])

    @app.post("/api/requests/{rid}/{action}")
    async def request_action(rid: int, action: str, body: dict | None = None, e: Engine = Depends(auth)):
        body = body or {}
        note = str(body.get("note", ""))
        if action == "edit":
            e.edit_request(rid, str(body.get("command", "")))
        elif action == "run":
            e.run_request(rid)
        elif action == "stop":
            e.stop_request(rid)
        elif action == "send":
            e.send_request(rid, body.get("text"), note)
        elif action == "withhold":
            e.withhold_request(rid, note)
        elif action == "decline":
            e.decline_request(rid, note)
        elif action == "review":
            return await e.review_request(rid)
        elif action == "review-stop":
            e.stop_review(rid)
        else:
            raise HTTPException(404)
        return {"ok": True}

    @app.post("/api/questions/{qid}")
    async def answer(qid: int, body: dict, e: Engine = Depends(auth)):
        e.answer_question(qid, [str(a) for a in body.get("answers", [])])
        return {"ok": True}

    @app.get("/api/screens/{name}")
    async def screen(name: str, e: Engine = Depends(auth)):
        return FileResponse(e.screen_file(name), headers={"Cache-Control": "no-store"})

    # ------------------------------------------------------------ the sandbox and its deliveries

    @app.post("/api/workspace/{action}")
    async def workspace(action: str, e: Engine = Depends(auth)):
        if action == "start":
            e.start_workspace()
        elif action == "reset":
            await e.reset_workspace()
        else:
            raise HTTPException(404)
        return {"ok": True}

    @app.post("/api/sandbox/remove")
    async def sandbox_remove(body: dict, e: Engine = Depends(auth)):
        """Remove the sandbox and everything of the app's in Podman, and Podman too if `podman` is true (as
        administrator: the desktop asks for the password). It runs on; Settings follows its state."""
        e.remove_sandbox(bool(body.get("podman")))
        return {"ok": True}

    @app.post("/api/podman/install")
    async def podman_install(e: Engine = Depends(auth)):
        """Install Podman with the app's own command for this distribution (podmansetup.py), as
        administrator: the desktop asks for the password. It runs on; the window follows its state."""
        e.install_podman()
        return {"ok": True}

    @app.post("/api/admin/cancel")
    async def admin_cancel(body: dict, e: Engine = Depends(auth)):
        """Cancel an install (or Podman's uninstall) running as administrator: "podman", "omarchy" or "removal"."""
        e.cancel_admin(str(body.get("what") or ""))
        return {"ok": True}

    @app.post("/api/omarchy/{action}")
    async def omarchy_action(action: str, e: Engine = Depends(auth)):
        """On Omarchy: install what it lacks (omarchy.py), as administrator, or put this app in its menu."""
        if action == "install":
            e.install_omarchy_setup()
        elif action == "self-entry":
            e.add_omarchy_entry()
        else:
            raise HTTPException(404)
        return {"ok": True}

    @app.get("/api/deliveries/{did}")
    async def delivery(did: str, e: Engine = Depends(auth)):
        return e.delivery_detail(did)

    @app.get("/api/deliveries/{did}/shots/{name}")
    async def delivery_shot(did: str, name: str, e: Engine = Depends(auth)):
        return FileResponse(e.delivery_file(did, name), headers={"Cache-Control": "no-store"})

    @app.post("/api/deliveries/{did}/{action}")
    async def delivery_action(did: str, action: str, e: Engine = Depends(auth)):
        if action == "install":
            return await e.install_delivery_async(did)
        if action == "reject":
            e.reject_delivery(did)
        elif action == "open":
            await e.open_app_async(did)         # where it is, asked off the loop
        elif action == "try":
            await e.try_delivery_async(did)
        elif action == "works":
            return e.app_manager.works_here(did)
        else:
            raise HTTPException(404)
        return {"ok": True}

    @app.get("/api/apps/{app_id}/changelog")
    async def app_changelog(app_id: str, e: Engine = Depends(auth)):
        return e.app_manager.read_changelog(app_id) or await e.app_manager.changelog(app_id)

    @app.get("/api/apps/{app_id}/changes/{change_id}")
    async def app_change(app_id: str, change_id: str, e: Engine = Depends(auth)):
        return e.app_manager.change_detail(app_id, change_id)

    @app.post("/api/apps/{app_id}/{action}")
    async def app_action(app_id: str, action: str, body: dict | None = None, e: Engine = Depends(auth)):
        m = e.app_manager
        if action == "check":
            return await m.check(app_id)
        if action == "summarize":
            return await m.summarize(app_id)
        if action == "skip":
            m.skip(app_id)
        elif action == "watch":
            m.set_watch(app_id, bool((body or {}).get("on", True)))
        elif action == "schedule":
            body = body or {}
            m.set_schedule(app_id, check_every=body.get("check_every"), build_when=body.get("build_when"))
        elif action == "rebuild":
            e._spawn(m.rebuild(app_id, by_user=True))
        elif action == "stop-build":
            m.stop_build(app_id)
        elif action == "build":
            # an app imported, or changes added from a shared app: built on the app's own release
            e._spawn(m.rebuild(app_id, by_user=True, tag=m.app(app_id).get("base_ref", "")))
        elif action == "share-preview":
            return e.sharing.preview(app_id)
        elif action == "export":
            # the notes as the user corrected them on the preview, if they did
            notes = (body or {}).get("notes")
            if notes:
                try:
                    await m.set_notes(app_id, notes)
                except delivery_mod.DeliveryError as err:
                    raise UserError(str(err)) from None
            return await e.sharing.export_async(app_id)     # saved off the loop (Downloads may be a share)
        elif action == "export-appimage":
            return await m.export_appimage_async(app_id)    # a big file checked and copied, off the loop, let go if stuck
        elif action == "reshare-later":
            m.reshare_later(app_id)
        elif action == "assistant":
            await m.assistant(app_id)
        elif action == "rollback":
            return await m.rollback_async(app_id)
        elif action == "remove":
            return await m.remove_async(app_id, keep_installed=bool((body or {}).get("keep_installed")))
        else:
            raise HTTPException(404)
        return {"ok": True}

    # ------------------------------------------------------------ one app, shared (share.py)

    @app.post("/api/share/upload")
    async def share_upload(request: Request, e: Engine = Depends(auth)):
        """A .vibe file someone gave the user: read (strictly) and reviewed, then deleted."""
        d = _upload_folder()
        path = d / f"share-{secrets.token_hex(16)}{share_mod.SUFFIX}"
        try:
            size = 0
            with open(path, "wb") as f:
                os.fchmod(f.fileno(), 0o600)
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > share_mod.MAX_FILE:
                        raise UserError("That file is too big to be a shared app.")
                    f.write(chunk)
            return e.sharing.peek(path)
        finally:
            path.unlink(missing_ok=True)

    @app.get("/api/share/{token}")
    async def share_view(token: str, e: Engine = Depends(auth)):
        return e.sharing.view(token)

    @app.post("/api/share/{token}/import")
    async def share_import(token: str, body: dict, e: Engine = Depends(auth)):
        return e.sharing.accept(token, into=str(body.get("into") or ""), name=str(body.get("name") or ""),
                                update=str(body.get("update") or ""))

    # ------------------------------------------------------------ backups

    def backup_file(e: Engine, body: dict) -> Path:
        """The backup a request means: one in the backup folder (by name), or one the user uploaded. One in the
        folder isn't looked at here, on the event loop (the folder may be a share that has gone): reading it says
        whether it is there (backup.read_backup, on a thread of its own)."""
        name, file = str(body.get("name") or ""), str(body.get("file") or "")
        if name:
            if not backup_mod.NAME.fullmatch(name):
                raise UserError("That isn't one of your backups.")
            return e.backups.folder() / name
        if re.fullmatch(r"[0-9a-f]{32}", file):
            path = upload_dir() / f"restore-{file}{backup_mod.SUFFIX}"      # in this user's cache, on this computer
            if not path.is_file():
                raise UserError("That backup isn't there any more.")
            return path
        raise UserError("Which backup?")

    @app.get("/api/backups")
    async def backups(e: Engine = Depends(auth)):
        await e.backups.look()                  # what the folder holds now (folders.SHARE_SECONDS at most)
        return e.backups.view()

    @app.post("/api/backups")
    async def backup_now(body: dict | None = None, e: Engine = Depends(auth)):
        body = body or {}
        password = str(body.get("password") or "") or None
        with creds.users_own():
            if password and body.get("save_password"):
                e.backups.set_password(password)
            out = await e.backups.backup(password)
        return {k: v for k, v in out.items() if k != "manifest"}

    @app.post("/api/backups/password")
    async def backup_password(body: dict, e: Engine = Depends(auth)):
        with creds.users_own():
            e.backups.set_password(str(body.get("password") or "") or None)
        return {"ok": True}

    @app.post("/api/backups/open-folder")
    async def backups_folder(e: Engine = Depends(auth)):
        folder = e.backups.folder()
        try:
            await folders.make(str(folder), what=f"The backup folder {folder}")     # asked off the loop, with a limit
        except OSError as err:
            raise UserError(str(err)) from None
        await asyncio.create_subprocess_exec("xdg-open", str(folder), env=host_env())
        return {"ok": True}

    @app.post("/api/restore/upload")
    async def restore_upload(request: Request, e: Engine = Depends(auth)):
        """A backup file from elsewhere (another computer's): kept in the cache until it's restored."""
        token = secrets.token_hex(16)
        d = _upload_folder()
        for old in d.glob(f"restore-*{backup_mod.SUFFIX}"):
            if time.time() - old.stat().st_mtime > 86400:
                old.unlink(missing_ok=True)
        path = d / f"restore-{token}{backup_mod.SUFFIX}"
        if int(request.headers.get("content-length") or 0) > backup_mod.MAX_UPLOAD:
            raise UserError("That file is too big to be a backup.")
        try:
            size, look_at = 0, 0                    # the free space is looked at every 64 MB
            with open(path, "wb") as f:
                os.fchmod(f.fileno(), 0o600)
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > backup_mod.MAX_UPLOAD:
                        raise UserError("That file is too big to be a backup.")
                    if size >= look_at:
                        if shutil.disk_usage(d).free < backup_mod.KEEP_FREE + len(chunk):
                            raise UserError("There isn't enough free space on this computer to take in that backup.")
                        look_at = size + (64 << 20)
                    f.write(chunk)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return {"file": token}

    @app.post("/api/restore/peek")
    async def restore_peek(body: dict, e: Engine = Depends(auth)):
        return await e.backups.peek_async(backup_file(e, body), str(body.get("password") or ""))

    @app.post("/api/restore")
    async def restore(body: dict, e: Engine = Depends(auth)):
        path = backup_file(e, body)
        with creds.users_own():
            out = await e.backups.restore(path, str(body.get("password") or ""))
        if path.parent == upload_dir():
            path.unlink(missing_ok=True)
        return out

    @app.post("/api/open-folder")
    async def open_folder(body: dict, e: Engine = Depends(auth)):
        target = e.conv.dir if e.conv else None
        if body.get("export"):
            # a .vibe file or an AppImage just saved, shown in its folder
            p = Path(str(body["export"]))
            if p.suffix not in (share_mod.SUFFIX, ".AppImage") or p.parent not in e.sharing.export_folders():
                raise UserError("That isn't an app you exported.")
            try:
                there = await folders.is_file(str(p), what="Your Downloads folder")      # off the loop, with a limit
            except OSError as err:
                raise UserError(str(err)) from None
            if not there:
                raise UserError("That isn't an app you exported.")
            await asyncio.create_subprocess_exec("xdg-open", str(p.parent), env=host_env())
            return {"ok": True}
        if body.get("delivery"):
            installed = e.delivery_detail(str(body["delivery"])).get("installed_to")
            target = Path(installed) if installed else target
            try:
                # (asked off the loop: the install folder may be a share that has gone)
                folder = bool(target) and await folders.kind(str(target), what="The folder it was installed in") == "folder"
            except OSError as err:
                raise UserError(str(err)) from None
            target = target if folder else (target.parent if target else None)
        if target:
            await asyncio.create_subprocess_exec("xdg-open", str(target), env=host_env())
        return {"ok": True}

    # ------------------------------------------------------------ events

    # ------------------------------------------------------------ the user's other computers (sync/)
    @app.post("/api/sync/pair")
    async def sync_pair(e: Engine = Depends(auth)):
        """A code for another computer to type, whenever it's ready: it comes at once (tor starts meanwhile),
        and works until it's used or cancelled."""
        return e.sync.pair_show()

    @app.post("/api/sync/join")
    async def sync_join(body: dict, e: Engine = Depends(auth)):
        return e.sync.pair_join(str(body.get("code") or ""), check=body.get("check") is True)

    @app.post("/api/sync/check")
    async def sync_check(body: dict, e: Engine = Depends(auth)):
        """The code shown: whether the numbers are checked on both screens before a computer is added."""
        e.sync.pair_check(body.get("on") is True)
        return {"ok": True}

    @app.post("/api/sync/decide")
    async def sync_decide(body: dict, e: Engine = Depends(auth)):
        """The user's answer: do both computers show these numbers?"""
        e.sync.pair_decide(body.get("same") is True)
        return {"ok": True}

    @app.post("/api/sync/cancel")
    async def sync_cancel(e: Engine = Depends(auth)):
        await e.sync.pair_cancel()
        return {"ok": True}

    @app.post("/api/sync/name")
    async def sync_name(body: dict, e: Engine = Depends(auth)):
        e.sync.rename(str(body.get("name") or ""))
        return {"ok": True}

    @app.post("/api/sync/now")
    async def sync_now(e: Engine = Depends(auth)):
        e.sync.sync_now()
        return {"ok": True}

    @app.post("/api/sync/dismiss")
    async def sync_dismiss(e: Engine = Depends(auth)):
        e.sync.dismiss()
        return {"ok": True}

    @app.post("/api/sync/members/{member_id}/remove")
    async def sync_remove(member_id: str, e: Engine = Depends(auth)):
        e.sync.remove(member_id)
        return {"ok": True}

    @app.post("/api/sync/leave")
    async def sync_leave(e: Engine = Depends(auth)):
        return await e.sync.leave()

    @app.post("/api/sync/apps/{app_id}/keep")
    async def sync_keep(app_id: str, e: Engine = Depends(auth)):
        """An app another computer removed, kept on this one."""
        e.sync.keep_here(app_id)
        return {"ok": True}

    @app.get("/api/sync/apps/{app_id}/compare")
    async def sync_compare(app_id: str, item: str, e: Engine = Depends(auth)):
        return e.sync.compare(app_id, item)

    @app.post("/api/sync/apps/{app_id}/resolve")
    async def sync_resolve(app_id: str, body: dict, e: Engine = Depends(auth)):
        """A change edited on more than one computer: the user keeps this one's ("mine"), or takes the
        version of the computer whose id `keep` is."""
        e.sync.resolve(app_id, str(body.get("item") or ""), str(body.get("keep") or ""))
        return {"ok": True}

    @app.websocket("/ws/events")
    async def ws_events(ws: WebSocket):
        if not check(ws.query_params.get("t")):
            await ws.close(code=4403)
            return
        await ws.accept()
        q: asyncio.Queue = asyncio.Queue()
        listeners.add(q)
        try:
            await ws.send_text(json.dumps({"type": "state", "state": app.state.engine.snapshot()}, default=str))
            receiver = asyncio.create_task(ws.receive_text())
            while True:
                getter = asyncio.create_task(q.get())
                done, _ = await asyncio.wait({getter, receiver}, return_when=asyncio.FIRST_COMPLETED)
                if receiver in done:
                    getter.cancel()
                    receiver.result()  # raises on disconnect
                    receiver = asyncio.create_task(ws.receive_text())
                    continue
                await ws.send_text(getter.result())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            listeners.discard(q)

    return app


def _ours(path: Path) -> bool:
    """A folder of this user's own, itself and not a link to one."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()


def runtime_dir() -> Path:
    """This copy's own folder, for what it runs and listens on: the wrapper Claude Code is started with,
    tor's sockets, an AppImage being tried, and the gateway's sockets where there is no XDG_RUNTIME_DIR. Made
    here, 0700. Without XDG_RUNTIME_DIR it is in /tmp, named for the process: another user could make that
    folder first (the number can be guessed) and have the app run a wrapper of theirs, so one that is anyone
    else's, or a link, is never used; a new folder of a name no one can know is made instead (tempfile).
    (As DA Toolkit's sessions/askpass.py and SealedLore's phone/torrc.py make theirs, Nov 2026.)"""
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or "/tmp")
    # sweep leftovers from instances that were killed before they could clean up (only this user's own)
    for d in base.glob("davibemanager-*"):
        pid = d.name.removeprefix("davibemanager-")
        if pid.isdigit() and not Path(f"/proc/{pid}").exists() and _ours(d):
            shutil.rmtree(d, ignore_errors=True)
    d = base / f"davibemanager-{os.getpid()}"
    try:
        d.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except OSError:
        pass                                    # (a base that can't be written: the folder below says so)
    if not _ours(d):
        d = Path(tempfile.mkdtemp(prefix=f"davibemanager-{os.getpid()}-", dir=base if base.is_dir() else None))
    os.chmod(d, 0o700)
    return d
