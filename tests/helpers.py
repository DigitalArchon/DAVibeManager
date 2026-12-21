"""A fake OpenAI-compatible streaming endpoint, and helpers shared by the engine tests."""

import asyncio
import json

import httpx

BASE = "https://fake.example/api/v1"


def sse(*chunks):
    lines = []
    for delta, finish in chunks:
        body = {"id": "c1", "object": "chat.completion.chunk", "created": 0, "model": "m",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        lines.append(f"data: {json.dumps(body)}\n\n")
    lines.append("data: [DONE]\n\n")
    return "".join(lines)


def tool_call_stream(args: dict, text="Let's check that.", name="propose_commands"):
    raw = json.dumps(args)
    half = len(raw) // 2
    return sse(
        ({"role": "assistant", "content": text}, None),
        ({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                          "function": {"name": name, "arguments": raw[:half]}}]}, None),
        ({"tool_calls": [{"index": 0, "function": {"arguments": raw[half:]}}]}, None),
        ({}, "tool_calls"),
    )


def text_stream(text="Done."):
    return sse(({"role": "assistant", "content": text}, None), ({}, "stop"))


class FakeAPI:
    def __init__(self):
        self.responses = []    # queued SSE bodies
        self.completions = []  # queued texts for non-streaming requests
        self.requests = []     # captured request JSON

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"object": "list", "data": [
                {"id": "anthropic/claude-opus-5.5", "object": "model", "created": 0, "owned_by": "x"},
                {"id": "TEE/glm-5.3", "object": "model", "created": 0, "owned_by": "x"},
                {"id": "private/glm-5-3", "object": "model", "created": 0, "owned_by": "x"}]})
        body = json.loads(request.content)
        self.requests.append(body)
        assert request.headers["authorization"] == "Bearer sk-test"
        if not body.get("stream"):
            return httpx.Response(200, json={"id": "c", "object": "chat.completion", "created": 0, "model": body["model"],
                                             "choices": [{"index": 0, "finish_reason": "stop",
                                                          "message": {"role": "assistant", "content": self.completions.pop(0)}}]})
        return httpx.Response(200, text=self.responses.pop(0), headers={"content-type": "text/event-stream"})


async def wait_for(cond, what="condition", tries=300):
    for _ in range(tries):
        if cond():
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"{what} did not happen")


class AppProcess:
    """The real app (app.run, in the browser with --no-open) in a process of its own, in the test's own folders: no
    single-instance name of this user's (a running copy would be handed the launch), no keyring, no display or
    session bus, and nothing on PATH, so no podman (this computer's sandbox is never touched) and no other program.
    `prelude` runs in that process before the app starts; `path` goes first on its sys.path. Lines it prints are
    read into `lines`; `url` and `token` are the address it prints once its server has started."""

    def __init__(self, tmp_path, *, prelude: str = "", path=(), env: dict | None = None):
        import os
        import socket
        import subprocess
        import sys
        import textwrap
        import threading

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        from conftest import short_dir

        home = tmp_path / "home"
        (tmp_path / "empty-bin").mkdir(exist_ok=True)
        runtime = short_dir()                   # the gateway's sockets are made in it: a short path (at most 107 bytes)
        base = {"HOME": str(home), "PATH": str(tmp_path / "empty-bin"), "LC_ALL": "C.UTF-8",
                "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring", "XDG_RUNTIME_DIR": str(runtime)}
        for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            base[var] = str(tmp_path / var.lower())
        name = ("\0davibemanager-test-%d-%s" % (os.getpid(), tmp_path.name)).encode()
        code = textwrap.dedent(f"""
            import sys
            sys.path[:0] = {[str(p) for p in path]!r}
            from davibemanager import app, netpolicy, tray
            tray._socket_name = lambda: {name!r}
            netpolicy.router_public_addresses = lambda timeout=0.6: []
        """) + textwrap.dedent(prelude) + f"\napp.run(['--no-open', '--port', '{self.port}'])\n"
        self.proc = subprocess.Popen([sys.executable, "-I", "-c", code], env={**base, **(env or {})},
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True)
        self.lines: list[str] = []
        self._eof = False
        self._changed = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()
        self.wait_for_line(f"http://127.0.0.1:{self.port}/#t=", 30)
        self.url = f"http://127.0.0.1:{self.port}"
        self.token = next(line for line in self.lines if "/#t=" in line).split("/#t=", 1)[1].strip()

    def _read(self) -> None:
        for line in self.proc.stdout:
            with self._changed:
                self.lines.append(line.rstrip("\n"))
                self._changed.notify_all()
        with self._changed:
            self._eof = True
            self._changed.notify_all()

    def wait_for_line(self, text: str, limit: float) -> str:
        """The first line it printed with `text` in it, waited for `limit` seconds at most."""
        import time
        deadline = time.monotonic() + limit
        with self._changed:
            while True:
                found = next((line for line in self.lines if text in line), None)
                if found is not None:
                    return found
                left = deadline - time.monotonic()
                if left <= 0 or self._eof:
                    printed = "\n".join(self.lines)
                    raise AssertionError(f"no line with {text!r} within {limit} s; it printed:\n{printed}")
                self._changed.wait(min(left, 0.2))

    def get(self, path: str) -> httpx.Response:
        return httpx.get(self.url + path, headers={"x-token": self.token}, timeout=10)

    def post(self, path: str, body=None) -> httpx.Response:
        return httpx.post(self.url + path, headers={"x-token": self.token}, json=body or {}, timeout=10)

    def ended_within(self, limit: float) -> float | None:
        """How long it took to end, if it did within `limit` seconds (else None: it is killed)."""
        import subprocess
        import time
        started = time.monotonic()
        try:
            self.proc.wait(limit)
            return time.monotonic() - started
        except subprocess.TimeoutExpired:
            self.close()
            return None

    def close(self) -> None:
        import subprocess
        if self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                pass
