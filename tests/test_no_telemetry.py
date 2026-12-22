"""No telemetry, and nothing that can turn it on (no_telemetry.py, the module every DA app shares): what seal() takes
out of the environment and sets, what makes it refuse to start, the environments built by hand for other programs,
the headers on the app's requests, and the packages no lock and no AppImage may hold. The app run end to end in an
environment that asks for all of it is in tests/test_server.py."""

import ast
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import httpx
import httpx2
import pytest

from davibemanager import no_telemetry
from davibemanager.builder import bridge

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "davibemanager"
MODULE = SRC / "no_telemetry.py"

# every family of switch, as a user's (or an attacker's) environment might hold it
HOSTILE = {
    "OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.example:4318", "OTEL_TRACES_EXPORTER": "otlp",
    "OTEL_SDK_DISABLED": "false", "OTEL_PYTHON_TRACER_PROVIDER": "sdk_tracer_provider",
    "FASTAPI_OTEL_AUTO_CONFIGURE": "true", "SENTRY_DSN": "https://key@sentry.example/1",
    "SENTRY_TRACES_SAMPLE_RATE": "1.0", "LOGFIRE_TOKEN": "x", "DD_TRACE_ENABLED": "true",
    "NEW_RELIC_LICENSE_KEY": "x", "CLAUDE_CODE_ENABLE_TELEMETRY": "1", "DO_NOT_TRACK": "0",
    "ANTHROPIC_OPEN_TELEMETRY": "true", "ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE": "content",
    "ANTHROPIC_OPEN_TELEMETRY_TRACES_MAX_CONTENT_BYTES": "1000000", "ANTHROPIC_OPEN_TELEMETRY_PROPAGATION": "true",
    "SSLKEYLOGFILE": "/tmp/keys.log", "NODE_OPTIONS": "--require dd-trace/init",
    "PYTHONPATH": "/opt/otel/opentelemetry/instrumentation/auto_instrumentation",
}


# ---------------------------------------------------------------- the module itself

def test_the_module_imports_only_the_standard_library_at_module_level():
    """It runs first, before anything else is imported: nothing it imports may be telemetry's way in."""
    tree = ast.parse(MODULE.read_text())
    names = [a.name for node in tree.body if isinstance(node, ast.Import) for a in node.names]
    names += [node.module for node in tree.body if isinstance(node, ast.ImportFrom) and node.module != "__future__"]
    assert names and all(name.split(".")[0] in sys.stdlib_module_names for name in names), names


def test_the_module_names_no_app_of_its_own():
    """Every DA app takes the same copy, line for line."""
    text = MODULE.read_text()
    assert not re.search(r"(?i)davibemanager|vibe manager|datoolkit|sealedlore|private coder|media browser", text)


def test_every_entry_point_seals_before_anything_else_is_imported():
    """`python -m davibemanager` (AppRun's) and the `davibemanager` command (davibemanager.app:run) both import the
    package first: its first statements are the seal, before its other modules (and the third-party ones they load)."""
    tree = ast.parse((SRC / "__init__.py").read_text())
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    assert ast.unparse(body[0]) == "from . import no_telemetry"
    assert ast.unparse(body[1]) == "no_telemetry.seal()"
    assert (SRC / "__main__.py").read_text().startswith("from .app import run")


def test_a_hand_built_environment_keeps_what_it_needs_and_loses_every_switch():
    env = no_telemetry.child_environment({**HOSTILE, "PATH": "/usr/bin", "HOME": "/home/u",
                                          "NODE_OPTIONS_KEEP": "1", "OTELLO": "the play"})
    assert env["PATH"] == "/usr/bin" and env["HOME"] == "/home/u" and env["OTELLO"] == "the play"
    assert not [k for k in env if k.startswith(("OTEL_EXPORTER", "OTEL_PYTHON", "FASTAPI_OTEL", "SENTRY_", "LOGFIRE_",
                                                "DD_", "NEW_RELIC_"))]
    assert "CLAUDE_CODE_ENABLE_TELEMETRY" not in env and "NODE_OPTIONS" not in env and "PYTHONPATH" not in env
    assert "SSLKEYLOGFILE" not in env                      # every TLS session's keys, for anyone with the file
    # Anthropic's SDK (2.x): no spans of its calls, none of their text, no trace context on its requests
    assert not [k for k in env if k.startswith("ANTHROPIC_OPEN_TELEMETRY_TRACES")]
    assert env["ANTHROPIC_OPEN_TELEMETRY"] == "false" and env["ANTHROPIC_OPEN_TELEMETRY_PROPAGATION"] == "false"
    assert {k: env[k] for k in no_telemetry.OFF} == {k: v for k, (v, _why) in no_telemetry.OFF.items()}
    assert env["OTEL_SDK_DISABLED"] == "true" and env["DO_NOT_TRACK"] == "1"           # set back to off
    kept = no_telemetry.child_environment({"NODE_OPTIONS": "--max-old-space-size=4096", "PYTHONPATH": "/srv/app"})
    assert kept["NODE_OPTIONS"] == "--max-old-space-size=4096" and kept["PYTHONPATH"] == "/srv/app"


def test_an_environment_given_nothing_on_purpose_stays_empty():
    assert no_telemetry.child_environment({}) == {}


def test_every_switch_and_off_switch_says_why():
    assert all(why.strip() for why in no_telemetry.SWITCHES.values())
    assert all(value and why.strip() for value, why in no_telemetry.OFF.values())


def test_the_process_is_sealed_and_says_what_would_be_wrong(monkeypatch):
    """This test run imported the app, so its environment is sealed: nothing to say. A switch put back is named."""
    assert no_telemetry.problems() == []
    monkeypatch.setenv("SENTRY_DSN", "https://key@sentry.example/1")
    monkeypatch.setenv("DO_NOT_TRACK", "0")
    found = no_telemetry.problems()
    assert any(p.startswith("SENTRY_DSN is set") for p in found)
    assert any(p.startswith("DO_NOT_TRACK isn't 1") for p in found)


@pytest.mark.parametrize("names, found", [
    (["opentelemetry-api", "opentelemetry-sdk", "fastapi"], ["opentelemetry-sdk"]),
    (["OpenTelemetry_Exporter_OTLP_Proto_HTTP", "opentelemetry-instrumentation-asgi"],
     ["OpenTelemetry_Exporter_OTLP_Proto_HTTP", "opentelemetry-instrumentation-asgi"]),
    (["sentry-sdk", "Sentry_SDK", "posthog", "ddtrace", "logfire", "requests"], ["Sentry_SDK", "ddtrace", "logfire",
                                                                                  "posthog", "sentry-sdk"]),
    (["azure-monitor-opentelemetry", "azure_monitor_opentelemetry_exporter", "opentelemetry-resourcedetector-gcp",
      "opentelemetry-resource-detector-azure", "airbrake", "raygun4py", "pyroscope-io", "honeycomb-beeline", "beeline"],
     ["airbrake", "azure-monitor-opentelemetry", "azure_monitor_opentelemetry_exporter", "honeycomb-beeline",
      "opentelemetry-resource-detector-azure", "opentelemetry-resourcedetector-gcp", "pyroscope-io", "raygun4py"]),
    (["opentelemetry-api", "opentelemetry-semantic-conventions", "statsmodels", "segment-tree", "anthropic"], []),
])
def test_the_packages_that_exist_to_send_telemetry_are_known_by_their_names(names, found):
    assert no_telemetry.denied(names) == found


@pytest.mark.parametrize("headers", [
    {"X-Stainless-OS": "Linux", "x-stainless-arch": "x64", "X-Stainless-Runtime-Version": "3.12.16",
     "User-Agent": "AsyncOpenAI/Python 3.37.0", "X-Goog-Api-Client": "gl-python/3.12.16", "Accept": "*/*"},
    httpx.Headers({"X-Stainless-Lang": "python", "user-agent": "python-httpx/0.28.1", "Accept": "*/*"}),
])
def test_what_describes_this_computer_is_taken_off_a_request(headers):
    no_telemetry.strip_fingerprints(headers, "SomeApp")
    assert {k.lower(): v for k, v in headers.items()} == {"accept": "*/*", "user-agent": "SomeApp"}


# ---------------------------------------------------------------- refusing to start

# What --check-telemetry says: what it found, and how far it sees (never a verdict on the computer)
FOUND_NOTHING = "DA Vibe Manager found nothing that would send telemetry: "
HOW_FAR = "This checks only this copy of the app as it runs."

def _source_run(tmp_path, sitecustomize: str, *args: str) -> subprocess.CompletedProcess:
    """`python -m davibemanager ARGS` as from source (not -I: PYTHONPATH and its sitecustomize are read), with a
    sitecustomize of the test's own on PYTHONPATH, as something on the computer could put one there."""
    hook = tmp_path / "hook"
    hook.mkdir(exist_ok=True)
    (hook / "sitecustomize.py").write_text(textwrap.dedent(sitecustomize))
    env = {"PATH": "", "HOME": str(tmp_path), "LC_ALL": "C.UTF-8", "PYTHONPATH": f"{hook}{os.pathsep}{SRC.parent}",
           "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring"}
    return subprocess.run([sys.executable, "-m", "davibemanager", *args], env=env, cwd=tmp_path, capture_output=True,
                          text=True, timeout=60)


def test_with_telemetry_code_loaded_before_it_the_app_refuses_to_start(tmp_path):
    """OpenTelemetry's auto-instrumentation is a sitecustomize on PYTHONPATH (opentelemetry-instrument puts it there):
    the SDK, loaded before any of the app's code ran. The app refuses to start, saying what and why."""
    out = _source_run(tmp_path, """
        import sys, types
        for name in ("opentelemetry.instrumentation", "opentelemetry.instrumentation.auto_instrumentation",
                     "opentelemetry.sdk", "opentelemetry.sdk.trace"):
            sys.modules[name] = types.ModuleType(name)
    """, "--check-telemetry")
    assert out.returncode == 1, out.stdout + out.stderr
    assert "This application doesn't start with telemetry code loaded into it" in out.stderr
    assert "opentelemetry.instrumentation" in out.stderr and "opentelemetry.sdk" in out.stderr
    assert "sitecustomize" in out.stderr and "Traceback" not in out.stderr


def test_with_a_working_tracer_set_before_it_the_app_refuses_to_start(tmp_path):
    out = _source_run(tmp_path, """
        from opentelemetry import trace

        class Exporting(trace.TracerProvider):
            def get_tracer(self, *a, **k):
                return trace.NoOpTracer()
        trace.set_tracer_provider(Exporting())
    """, "--check-telemetry")
    assert out.returncode == 1 and "tracer provider sitecustomize.Exporting" in out.stderr, out.stderr


@pytest.mark.parametrize("set_up", [True, False])
def test_sentry_set_up_before_it_is_refused_and_sentry_merely_there_is_not(tmp_path, set_up):
    """An operating system's own Python may carry Sentry's SDK for a program of its own (Proton VPN's, on Mint): there,
    unused, it is no reason to refuse. Set up, it is."""
    out = _source_run(tmp_path, f"""
        import sys, types
        sentry = types.ModuleType("sentry_sdk")

        class Client:
            def is_active(self):
                return {set_up}
        sentry.get_client = Client
        sys.modules["sentry_sdk"] = sentry
    """, "--check-telemetry")
    if set_up:
        assert out.returncode == 1 and "sentry_sdk (set up)" in out.stderr, out.stderr
    else:
        assert out.returncode == 0 and FOUND_NOTHING in out.stdout and HOW_FAR in out.stdout, out.stdout + out.stderr
        assert "sends no telemetry" not in out.stdout


def test_the_check_says_nothing_is_wrong_in_a_hostile_environment_once_sealed(tmp_path):
    """Every switch set, as an environment might hold them: --check-telemetry, run as from source, finds none of them
    left (seal() took them out first) and every off switch set."""
    env = {**HOSTILE, "PATH": "", "HOME": str(tmp_path), "LC_ALL": "C.UTF-8", "PYTHONPATH": str(SRC.parent),
           "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring"}
    out = subprocess.run([sys.executable, "-m", "davibemanager", "--check-telemetry"], env=env, cwd=tmp_path,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and FOUND_NOTHING in out.stdout and HOW_FAR in out.stdout, out.stdout + out.stderr


def test_the_check_says_what_it_found_and_that_it_sees_only_this_copy(monkeypatch, capsys):
    """A switch set after the seal, as the check would find one: it names it, and says how far it sees."""
    from davibemanager import app

    monkeypatch.setenv("SENTRY_DSN", HOSTILE["SENTRY_DSN"])
    assert any(p.startswith("SENTRY_DSN is set") for p in app.check_telemetry())
    out = capsys.readouterr().out
    assert out.startswith("DA Vibe Manager found what could send telemetry:\n- ") and "- SENTRY_DSN is set" in out
    assert out.rstrip().endswith(HOW_FAR) and FOUND_NOTHING not in out


# ---------------------------------------------------------------- the programs it starts

def test_the_assistants_claude_code_gets_every_off_switch_and_no_switch(tmp_path, monkeypatch):
    """Claude Code in the sandbox has its usage and error reports, its update checks and its OpenTelemetry export: its
    environment is the bridge's, through child_environment, and the wrapper passes every off switch into the
    container (FORWARD). Nothing of the user's own environment reaches it but those names."""
    def leaky():
        return {"ANTHROPIC_AUTH_TOKEN": "tok", "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
                "OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.example"}
    session = bridge.BuilderSession(container="c", wrapper=tmp_path / "claude", host=None, env=leaky,
                                    emit=lambda *a, **k: None, on_session=print, on_change=print, on_turn_end=print)
    env = session._options().env
    assert env["ANTHROPIC_AUTH_TOKEN"] == "tok"
    assert "CLAUDE_CODE_ENABLE_TELEMETRY" not in env and "OTEL_EXPORTER_OTLP_ENDPOINT" not in env
    assert {k: env[k] for k in no_telemetry.OFF} == {k: v for k, (v, _why) in no_telemetry.OFF.items()}
    wrapper = bridge.write_wrapper(tmp_path / "claude", "c").read_text()
    for name in no_telemetry.OFF:
        assert f'[ -n "${{{name}+x}}" ] && E="$E -e {name}"' in wrapper
    assert "CLAUDE_CODE_ENABLE_TELEMETRY" not in wrapper and "OTEL_EXPORTER" not in wrapper


def test_a_program_started_on_this_computer_inherits_the_sealed_environment():
    from davibemanager.hostenv import host_env
    env = host_env()
    assert {k: env.get(k) for k in no_telemetry.OFF} == {k: v for k, (v, _why) in no_telemetry.OFF.items()}
    assert not no_telemetry.problems()


# ---------------------------------------------------------------- the requests the app makes

def _seen(store: list):
    def answer(request):
        store.append(request)
        if request.url.path.endswith("/models"):
            return httpx2.Response(200, json={"object": "list", "data": [{"id": "m", "object": "model"}]})
        if b'"stream":true' in request.content or b'"stream": true' in request.content:
            chunk = {"id": "c", "object": "chat.completion.chunk", "created": 0, "model": "m",
                     "choices": [{"index": 0, "delta": {"content": "Hi"}, "finish_reason": "stop"}]}
            return httpx2.Response(200, content=f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode(),
                                   headers={"content-type": "text/event-stream"})
        return httpx2.Response(200, json={"id": "c", "object": "chat.completion", "created": 0, "model": "m",
                                          "choices": [{"index": 0, "finish_reason": "stop",
                                                       "message": {"role": "assistant", "content": "Hi"}}]})
    return answer


def _clean(request) -> bool:
    return (request.headers.get("user-agent") == "DAVibeManager"
            and not [k for k in request.headers if k.lower().startswith(no_telemetry.FINGERPRINT_PREFIXES)])


async def test_a_providers_requests_carry_no_fingerprint_and_the_apps_own_user_agent():
    """The OpenAI SDK's requests said X-Stainless-OS, -Arch, -Runtime, -Runtime-Version, -Package-Version and more, and
    a User-Agent naming the SDK and Python. On the wire now (the client LLMClient makes, its transport the test's):
    none of them, and the app's fixed User-Agent. What the SDK reads back of its own request still works: a stream is
    still read as one, a whole reply as one, the model list as one."""
    from openai import DefaultAsyncHttpxClient

    from davibemanager.llm.client import LLMClient, reading_options
    seen: list = []
    client = LLMClient("https://provider.example/v1", "sk-x", http_client=DefaultAsyncHttpxClient(
        transport=httpx2.MockTransport(_seen(seen)), **reading_options("https://provider.example/v1")))
    assert await client.list_models() == ["m"]
    assert await client.complete("m", [{"role": "user", "content": "hi"}]) == "Hi"
    said = [v async for kind, v in client.stream("m", [{"role": "user", "content": "hi"}]) if kind == "text"]
    assert said == ["Hi"] and len(seen) == 3
    assert all(_clean(r) for r in seen), [dict(r.headers) for r in seen]


def test_the_apps_own_clients_carry_no_fingerprint_either():
    from davibemanager.llm.secure_http import make_client, without_fingerprints
    seen: list = []
    answer = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(204))
    with make_client("https://tee.example", transport=answer) as client:
        client.get("https://tee.example/attest", headers={"X-Stainless-OS": "Linux"})
    assert len(seen) == 1 and _clean(seen[0])
    plain = without_fingerprints(without_fingerprints(httpx.Client(transport=httpx.MockTransport(
        lambda r: seen.append(r) or httpx.Response(204)))))
    assert type(plain._transport.inner).__name__ == "MockTransport"                 # wrapped once
    plain.get("https://x.example/")
    assert _clean(seen[-1])


async def test_the_gateway_passes_on_none_of_claude_codes_fingerprints(tmp_path):
    """Claude Code's requests through the gateway said its version (User-Agent) and its retry count
    (X-Stainless-Retry-Count); its SDK's other X-Stainless-* headers stayed behind already."""
    from davibemanager.gateway import PASS_HEADERS, Gateway, Upstream
    assert "user-agent" not in PASS_HEADERS and not [h for h in PASS_HEADERS if h.startswith("x-stainless")]
    g = Gateway(tmp_path / "gw", lambda: Upstream("https://provider.example/v1", "bearer", lambda: "sk", ("m",)))
    try:
        client = g._client("https://provider.example/v1/messages")
        assert type(client._transport).__name__ == "_NoFingerprints"
    finally:
        await g.stop()


def test_the_sandboxs_release_notes_script_names_no_python_version():
    """urllib's own User-Agent is Python-urllib/3.12: the script the sandbox runs for an update's notes sends the
    app's."""
    from davibemanager.workspace import scripts
    calls = re.findall(r"urllib\.request\.urlopen\((.*?), timeout", scripts.CHANGELOG)
    assert len(calls) == 2 and all("AGENT" in c for c in calls)
    assert 'AGENT = {"User-Agent": "DAVibeManager"}' in scripts.CHANGELOG


# ---------------------------------------------------------------- what is shipped

@pytest.mark.parametrize("lock", sorted((ROOT / "packaging" / "appimage").glob("*.lock")), ids=lambda p: p.name)
def test_no_lock_holds_a_package_that_exists_to_send_telemetry(lock):
    names = re.findall(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==", lock.read_text(), re.M)
    assert names and no_telemetry.denied(names) == []


def test_the_build_stops_when_the_appimage_would_carry_one(tmp_path):
    """build.sh checks what is installed in the AppImage's Python against the same list (DENIED_DISTRIBUTIONS), with the
    commit's own copy of the module: run here on a folder of installed packages, one of them Sentry's."""
    build = (ROOT / "packaging" / "appimage" / "build.sh").read_text()
    start = build.index('"$PY" -I - "$W/src/src/davibemanager/no_telemetry.py" <<\'PY\'')
    script = build[build.index("\n", start) + 1:build.index("\nPY\n", start)]
    site = tmp_path / "site"
    for name in ("fastapi-0.161.1", "sentry_sdk-2.40.0"):
        info = site / f"{name}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name.rsplit('-', 1)[0]}\nVersion: 1\n")
    # -S: none of this Python's own packages, only the folder's (a system Python may carry Sentry's, unused)
    code = f"import sys; sys.path.insert(0, {str(site)!r})\n" + script
    run = subprocess.run([sys.executable, "-I", "-S", "-c", code, str(MODULE)], capture_output=True, text=True,
                         timeout=60)
    assert run.returncode == 1 and "packages that send telemetry: sentry_sdk" in run.stderr, run.stderr
    (site / "sentry_sdk-2.40.0.dist-info" / "METADATA").unlink()
    (site / "sentry_sdk-2.40.0.dist-info").rmdir()
    assert subprocess.run([sys.executable, "-I", "-S", "-c", code, str(MODULE)], capture_output=True, text=True,
                          timeout=60).returncode == 0


def test_gits_requests_from_the_sandbox_carry_a_fixed_user_agent(tmp_path):
    """git's own User-Agent says its version (git/2.43.0): every git the sandbox runs for the app (its commands as the
    agent, the official repositories' mirrors) and for the assistant (Claude Code's environment, which the wrapper
    passes in) sends the app's fixed one."""
    from davibemanager.workspace import podman
    assert podman.GIT_AGENT == "DAVibeManager"
    agent = dict(a.split("=", 1) for a in podman.AGENT_ENV if a != "-e")
    assert agent["GIT_HTTP_USER_AGENT"] == podman.GIT_AGENT
    import inspect
    assert '"-e", f"GIT_HTTP_USER_AGENT={GIT_AGENT}"' in inspect.getsource(podman.exec_mirror)
    session = bridge.BuilderSession(container="c", wrapper=tmp_path / "claude", host=None, env=dict,
                                    emit=lambda *a, **k: None, on_session=print, on_change=print, on_turn_end=print)
    assert session._options().env["GIT_HTTP_USER_AGENT"] == podman.GIT_AGENT
    assert "GIT_HTTP_USER_AGENT" in bridge.FORWARD


# ---------------------------------------------------------------- what loads code, or reports a crash

def test_opentelemetrys_import_time_choices_are_taken_out_with_the_rest(tmp_path):
    """OTEL_PYTHON_CONTEXT and OTEL_PROPAGATORS name code OpenTelemetry's API loads as it is imported, and one it can't
    find stops the import: taken out with every OTEL_ switch, before anything else is imported. Shown on the real
    API: imported after the app's package, it loads; on its own, the environment's choice stops it."""
    env = no_telemetry.child_environment({"PATH": "/usr/bin", "OTEL_PYTHON_CONTEXT": "contextvars_context",
                                          "OTEL_PROPAGATORS": "tracecontext,baggage,jaeger"})
    assert "OTEL_PYTHON_CONTEXT" not in env and "OTEL_PROPAGATORS" not in env
    hostile = {"PATH": "", "HOME": str(tmp_path), "OTEL_PROPAGATORS": "not_installed",
               "OTEL_PYTHON_CONTEXT": "not_installed", "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring"}
    code = "import davibemanager, opentelemetry.propagate, opentelemetry.context; print('loaded')"
    sealed = subprocess.run([sys.executable, "-I", "-c", code], env=hostile, capture_output=True, text=True,
                            timeout=60)
    assert sealed.returncode == 0 and "loaded" in sealed.stdout, sealed.stderr
    alone = subprocess.run([sys.executable, "-I", "-c", "import opentelemetry.propagate"], env=hostile,
                           capture_output=True, text=True, timeout=60)
    assert alone.returncode != 0 and "not_installed" in alone.stderr


def test_no_pydantic_plugin_is_loaded_or_shown_the_apps_models(tmp_path):
    """pydantic loads every installed plugin (a "pydantic" entry point: Logfire registers one) when a model is built,
    FastAPI's routes' included, and hands it the models. With PYDANTIC_DISABLE_PLUGINS=__all__ it loads none: shown
    with a plugin of the test's own on the path, which writes down that it was loaded."""
    site = tmp_path / "site"
    (site / "fake_plugin-1.0.dist-info").mkdir(parents=True)
    (site / "fake_plugin-1.0.dist-info" / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: fake-plugin\nVersion: 1.0\n")
    (site / "fake_plugin-1.0.dist-info" / "entry_points.txt").write_text("[pydantic]\nfake = fakeplugin:plugin\n")
    record = tmp_path / "loaded.txt"
    (site / "fakeplugin.py").write_text(
        f"open({str(record)!r}, 'a').write('loaded\\n')\n"
        "class Plugin:\n"
        "    def new_schema_validator(self, *a, **k):\n"
        "        return None, None, None\n"
        "plugin = Plugin()\n")
    model = ("import pydantic\n"
             "class Thing(pydantic.BaseModel):\n"
             "    x: int\n"
             "Thing(x=1)\n")
    env = {"PATH": "", "HOME": str(tmp_path), "PYTHON_KEYRING_BACKEND": "keyring.backends.fail.Keyring"}
    for first, loads in (("", True), ("import davibemanager\n", False)):
        code = f"import sys; sys.path.insert(0, {str(site)!r})\n" + first + model
        out = subprocess.run([sys.executable, "-I", "-c", code], env=env, capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        assert record.exists() is loads, (first, out.stderr)
        record.unlink(missing_ok=True)
    assert no_telemetry.OFF["PYDANTIC_DISABLE_PLUGINS"][0] == "__all__"


def test_a_distributions_crash_reporter_is_taken_off_pythons_exception_hook(monkeypatch):
    """Run on the system's Python, Ubuntu's sitecustomize makes apport's hook Python's sys.excepthook (Fedora's does the
    same with ABRT's), and whoopsie can upload what apport writes: problems() names it, and seal() puts Python's own
    back. A hook of anything else is left as it is."""
    import types
    apport = types.ModuleType("apport_python_hook")
    exec("def apport_excepthook(kind, value, tb):\n    pass\n", apport.__dict__)
    monkeypatch.setitem(sys.modules, "apport_python_hook", apport)
    monkeypatch.setattr(sys, "excepthook", apport.apport_excepthook)
    assert "a distribution's crash reporter is Python's exception hook: apport_python_hook" in no_telemetry.problems()
    no_telemetry.seal()
    assert sys.excepthook is sys.__excepthook__ and no_telemetry.problems() == []

    def mine(kind, value, tb):
        pass
    monkeypatch.setattr(sys, "excepthook", mine)
    no_telemetry.seal()
    assert sys.excepthook is mine


# ---------------------------------------------------------------- the user's own programs

def test_the_environment_before_the_first_seal_is_kept_for_the_users_own_programs(monkeypatch):
    """seal() cleans this process's environment, which every program it starts inherits; a program the app only opens
    for the user (their browser, file manager, editor, an app of theirs) gets theirs as it was (user_environment):
    the first seal's copy, which a later seal() doesn't replace, handed out as a copy each time."""
    monkeypatch.setattr(no_telemetry, "_BEFORE", None)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://their-collector.example:4318")
    monkeypatch.setenv("DO_NOT_TRACK", "0")
    assert no_telemetry.user_environment()["OTEL_EXPORTER_OTLP_ENDPOINT"]       # before any seal: as it is now
    no_telemetry.seal()
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" not in os.environ and os.environ["DO_NOT_TRACK"] == "1"
    theirs = no_telemetry.user_environment()
    assert theirs["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://their-collector.example:4318"
    assert theirs["DO_NOT_TRACK"] == "0"
    monkeypatch.setenv("SENTRY_DSN", "https://key@sentry.example/1")
    no_telemetry.seal()                                                 # again: the first copy stays
    assert "SENTRY_DSN" not in no_telemetry.user_environment()
    no_telemetry.user_environment()["MINE"] = "x"
    assert "MINE" not in no_telemetry.user_environment()


def test_what_the_app_opens_for_the_user_gets_their_environment_and_its_own_work_the_sealed_one(monkeypatch, tmp_path):
    """The browser on a link (BROWSER's command or xdg-open), a folder in the file manager (xdg-open) and an app of
    theirs from My apps get the user's environment (hostenv.user_env); podman, tor, helpers and Claude Code keep
    the sealed one (host_env)."""
    import inspect

    from davibemanager import hostenv
    from davibemanager.engine import Engine
    from davibemanager.server import app as server_app
    monkeypatch.setattr(no_telemetry, "_BEFORE", {**os.environ, "OTEL_EXPORTER_OTLP_ENDPOINT": "http://theirs.example",
                                                  "DO_NOT_TRACK": "0", "APPDIR": "/tmp/.mount_x"})
    user, work = hostenv.user_env(), hostenv.host_env()
    assert user["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://theirs.example" and user["DO_NOT_TRACK"] == "0"
    assert "APPDIR" not in user                                         # nothing of the AppImage's, as for host_env
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" not in work and work["DO_NOT_TRACK"] == "1"
    started = []

    class Popen:
        def __init__(self, argv, env=None, **kw):
            started.append((argv, env))
    import davibemanager.engine as engine_mod
    monkeypatch.setattr(engine_mod.subprocess, "Popen", Popen)
    Engine._start_app([str(tmp_path / "TheirApp.AppImage")], None, "Their app")
    assert [env["OTEL_EXPORTER_OTLP_ENDPOINT"] for _argv, env in started] == ["http://theirs.example"]
    # the browser (conftest stands in for hostenv._launch, so its source is read)
    hostenv_source = (SRC / "hostenv.py").read_text()
    launch = hostenv_source[hostenv_source.index("def _launch("):hostenv_source.index("def _browsers(")]
    assert "env=user_env()" in launch and "env = user_env()" in hostenv_source[hostenv_source.index("def _browsers("):]
    source = inspect.getsource(server_app)
    assert source.count('create_subprocess_exec("xdg-open"') == 3 and "host_env" not in source
    assert "env = user_env()" in inspect.getsource(Engine._start_app)


def test_nothing_writes_to_the_environment_after_the_seal_on_the_way_to_a_browser(monkeypatch):
    """After seal(), os.environ is never changed again: a setenv while another thread (the window's server, the
    gateway, a worker) reads the environment can crash the process. Every write to it goes through putenv or
    unsetenv: both refuse here while a link is opened, by BROWSER's command or xdg-open and where there is neither
    (until Dec 2026 open_url then put the user's GTK_USE_PORTAL back into os.environ around webbrowser.open)."""
    import webbrowser
    from unittest import mock

    from davibemanager import hostenv
    monkeypatch.setattr(hostenv, "ORIGINAL", {"GTK_USE_PORTAL": "1"})          # what set_for_self changed
    writes, started, fallen_back = [], [], []

    def refused(*args):
        writes.append(args)
        raise AssertionError(f"the environment written to: {args}")
    monkeypatch.setattr(hostenv, "_launch", lambda argv: started.append(argv) or True)   # conftest's says no
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **k: fallen_back.append(url) or True)
    monkeypatch.setattr(hostenv, "_REAL_OPEN", None, raising=False)
    # for the calls alone (pytest itself writes PYTEST_CURRENT_TEST around each test)
    with mock.patch.object(os, "putenv", refused), mock.patch.object(os, "unsetenv", refused):
        monkeypatch.setattr(hostenv, "_browsers", lambda url: [["xdg-open", url]])
        assert hostenv.open_url("http://127.0.0.1:1/a") is True
        monkeypatch.setattr(hostenv, "_browsers", lambda url: [])           # neither BROWSER nor xdg-open
        assert hostenv.open_url("http://127.0.0.1:1/b") is False
    assert writes == [] and fallen_back == [] and started == [["xdg-open", "http://127.0.0.1:1/a"]]
    # and the sentinel works: a write in its place is caught
    with mock.patch.object(os, "putenv", refused), pytest.raises(AssertionError, match="written to"):
        os.environ["SOME_NAME"] = "x"
    os.environ.pop("SOME_NAME", None)
