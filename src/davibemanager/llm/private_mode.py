"""NanoGPT Private Mode: end-to-end encrypted chat with an attested enclave.

NanoGPT's `private/*` models run in Tinfoil's confidential-computing enclaves. Unlike the
`TEE/*` models, whose prompts pass NanoGPT's gateway in the clear, a Private Mode request body
is sealed on this machine to a key only the attested enclave holds, and the reply comes back
sealed the same way. NanoGPT relays ciphertext: it sees the account, the model, timing, sizes
and usage.

NanoGPT ships this as a Node proxy (`@nanogpt/private-mode`) run with `npx ...@latest`, so the
code holding the plaintext would come from, and be updated by, the party the encryption is
meant to keep out. Instead this module does what the proxy does using Tinfoil's own Python SDK,
pinned exactly in pyproject.toml. The design follows SealedLore's providers/private_mode.py.
This copy is the one DA Vibe Manager's and DA Private Coder's llm/private_mode.py are, line for
line but their imports and names (each app's test_shared_code holds them to it): a change is made
here first, then copied.

1. **Attest** (`Enclave.current`): Tinfoil's `SecureClient.verify` fetches the attestation
   bundle through NanoGPT's relay and checks it against the hardware vendor's roots (AMD SEV-SNP
   or Intel TDX) and Sigstore's record of the router release. The report binds the enclave's
   HPKE key. The latest release is looked up from Tinfoil's GitHub; an older one is reported,
   not refused, because rollouts lag.
2. **Preflight**: NanoGPT checks balance, reserves a charge and issues a cache scope. We send its
   sha256 as NanoGPT requires, but the sealed body carries **our own** random cache secret, so
   no one else (NanoGPT included) can probe our prompt cache.
3. **Seal** the body with EHBP (HPKE X25519 + AES-GCM) to the attested key and decrypt the reply.
   The transport refuses a 2xx reply that isn't sealed, and from tinfoil-ehbp 0.7.1 a 3xx
   (`redirect_refused` says so as we do); from 0.8.0 it hands a sealed success over only once its
   first chunk has opened (one that doesn't is raised by the request itself, before any of the
   reply, "open" included); we refuse any reply that isn't sealed too, whatever its
   status (until 0.7.1 EHBP passed a 3xx through as it came, so a reply the relay made itself, a
   302 with a model's answer in it, would otherwise have passed for the enclave's), one NanoGPT
   doesn't mark as Private Mode, and a stream that ends without its final chunk. An error the
   enclave sends inside the seal partway through a reply (the context too long, say) is the
   model's own word, and is said as it is (from DA Vibe Manager's copy, Nov 2026). What the
   relay says in an error is never sealed, so it is said to be the relay's, short and on one
   line. Nothing is ever sent unsealed and nothing falls back to the plain endpoint (`LLMClient`
   refuses `private/*`). The last two from DA Vibe Manager's copy of this module (Nov 2026).
   Anything else of the relay's an error quotes (a preflight refusal, an attestation bundle, the
   title of a key mismatch) goes the same way, through `relay_said`, without what can't be seen.
   Every answer is read only so far (llm/client.py capped_lines: gzip and deflate alone asked
   for, an error's body to 64 KB, a whole one to 32 MB, a line to 32 MB) and its JSON nested no
   deeper than secure_http.MAX_NESTING.

An attestation is given ATTEST_SECONDS in all, on a thread of its own: the SDK's fetches each have
a limit, the whole of them didn't, and a worker of asyncio.to_thread stuck in one was joined as
the app quit, with no limit. One not done in time is refused, and what it brings later is dropped
(Nov 2026).

The attestation is redone once it is five minutes old (or sooner, once the deadline the
attestation itself names has passed: Tinfoil's V3 freshness, `Verified.expires_at`, on the direct
path), once more if the enclave says the key has changed, and whenever the technician asks (the top bar's "Click to re-check":
`Enclave.current(fresh=True)`). Its age is read off a clock that runs on while the machine
sleeps (dcap.since_boot): time.monotonic stops, so a laptop woken after hours took an
attestation made before it slept for minutes old.

**Retired models.** The enclave is Tinfoil's router whatever the model, so a `private/` model
NanoGPT no longer offers (private/glm-5-3-flash, Oct 2026) attests fine, and its first message
would come back as a bare "HTTP 4xx" from the preflight. So before a model is attested or
sent to, it is looked up in the relay's public list of Private Mode models (no key is sent;
the list is kept five minutes, like the attestation): a model that is gone raises
`ModelRetired`, which names the end-to-end encrypted models the list still has, and nothing
is sent. A preflight refusal for a model off the list says so too, on every path. A list that
can't be read claims nothing: the preflight still refuses a model that is gone.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import AsyncIterator, Awaitable, Callable
from urllib.parse import urlparse

import httpx
from openai.types.chat import ChatCompletionChunk

from .. import netpolicy as netguard
from ..safety.hidden import visible
from . import sdk_guard
from .capabilities import norm_id
from .client import StreamAccumulator, capped_lines, is_private_mode, openai_messages, read_lines
from .dcap import since_boot
from .secure_http import ACCEPT_ENCODING, USER_AGENT, ProviderError, loads
from .tinfoil_v3 import MLKEM768_X25519, SUITE_WORDS, X25519

RELAY_PATH = "/api/v1/private/tinfoil"
ROUTER_REPO = "tinfoilsh/confidential-model-router"
PRIVATE_HOSTS = frozenset({"nano-gpt.com", "api.nano-gpt.com"})
MAX_AGE_SECONDS = 5 * 60
# An attestation of the enclave, in all (bundle, Sigstore's records, the checks): as tinfoil_direct's
# and tee.py's ATTEMPT_SECONDS
ATTEST_SECONDS = 180.0
TIMEOUT_SECONDS = 300.0
PREFLIGHT_TIMEOUT_SECONDS = 30.0
ENCLAVE_URL_HEADER = "X-Tinfoil-Enclave-Url"
CACHE_SECRET_FIELD = "user_cache_secret"
REQUIRED_STEPS = ("verifyCode", "verifyEnclave", "compareMeasurements")

# Request fields Tinfoil's router accepts (the proxy's PRIVATE_TINFOIL_CHAT_COMPLETION_BODY_FIELDS,
# @nanogpt/private-mode 0.2.22). Anything else is dropped before sealing.
ALLOWED_FIELDS = frozenset({
    "chat_template_kwargs", "frequency_penalty", "logit_bias", "max_tokens", "messages", "model",
    "parallel_tool_calls", "presence_penalty", "reasoning_effort", "response_format", "seed", "stop",
    "stream", "stream_options", "temperature", "tool_choice", "tools", "top_p", "user",
})
_ASSISTANT_REASONING_FIELDS = ("reasoning", "reasoning_content", "reasoning_details")
# The efforts Inkling's template takes (the proxy's inklingReasoning.js, 0.2.32).
_INKLING_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max", "auto"})
# The top-level effort GLM-5.x and Kimi K3 take (low, high, max), for each level asked: never more than
# asked, and the least they have for "none", since neither can be kept from reasoning (SealedLore's
# _GLM_EFFORT). An effort they don't name goes as high.
_GLM_EFFORT = {"none": "low", "minimal": "low", "low": "low", "medium": "high", "high": "high",
               "xhigh": "max", "max": "max"}
# Kimi K3's output allowance when none is asked (the proxy's outputAllowance.js): it may reason for tens
# of thousands of tokens before it answers
KIMI_MAX_TOKENS = 16_384
KIMI_MAX_TOKENS_AT_MAX = 65_536


class PrivateModeError(Exception):
    through_enclave = False     # a refusal carrying the enclave's nonce: it may have run, so never sent again
    final = False               # one that asking again would only make worse (`not_again`), whatever its status

    def __init__(self, message: str, status_code: int | None = None, body: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.body = body


class ModelRetired(PrivateModeError):
    """NanoGPT no longer offers this Private Mode model (or Tinfoil this model: `service`,
    llm/tinfoil_direct.py), so nothing was sent to it. `offered`: the models the service's list
    does have, to choose from instead."""

    def __init__(self, model: str, offered: list[str] = (), status_code: int | None = None, body: str = "",
                 *, service: str = "NanoGPT's Private Mode"):
        super().__init__(f"{model} is no longer offered by {service}; "
                         f"choose another end-to-end encrypted model", status_code, body)
        self.model = model
        self.service = service
        self.offered = [m for m in offered if m != model]


# The code of the relay's refusal while it has Private Mode paused on an account, every private/ model with it: one that
# was asked for kept being answered as another (SealedLore, live, Dec 30 2026: DeepSeek V4.1 Flash, which was being
# replaced).
MISMATCH_PAUSED = "private_model_mismatch_paused"


def not_again(body: str) -> str:
    """Why a refusal the relay wrote so is not to be asked again, whatever its status, with what to do; "" for any
    other. NanoGPT refuses a reply that came from another model than the one it authorised, and pauses Private Mode on
    the whole account after a few: asking again after each, as after any 429 or 502, is what brings that on."""
    try:
        error = loads(body or "").get("error")
        code = str(error.get("code") or "")
    except (ValueError, AttributeError):
        return ""
    if code == MISMATCH_PAUSED:
        return ("NanoGPT has paused Private Mode on your account for a while, every private/ model with it, because one "
                "that was asked for kept being answered as another. Choose another model in place of that one, and wait "
                "some minutes")
    if "model_mismatch" in code:
        return ("the private model asked for was answered as another model, so NanoGPT refused the reply. It may have "
                "been replaced: choose another private model. Asking again would have NanoGPT pause Private Mode on "
                "your account")
    return ""


def relay_said(text: str, limit: int = 200) -> str:
    """What NanoGPT's relay wrote, or an SDK error quoting it, as an error may say it: never
    sealed, and shown, logged and, when a research run fails, given to the chat model as its
    tool's result. So on one line, short, and without what can't be seen (safety/hidden.py:
    control, bidi, zero-width and tag characters), so it can't pass for the model's words or
    carry an instruction to it that the technician doesn't see. Cut before it is cleaned: an
    error body can be 64 MiB."""
    return " ".join(visible(re.sub(r"[\x00-\x1f\x7f\x85\u2028\u2029]", " ", text[:4096])).split())[:limit]


def redirect_refused(error: Exception) -> PrivateModeError:
    """Our own refusal of a 3xx in reply to a sealed request. tinfoil-ehbp 0.7.1 refuses one itself
    (UnexpectedRedirectError), before the reply reaches our check of it, and it was told as "the
    encrypted reply couldn't be opened: … status 307 …" (Dec 2026). Its error names the status
    alone: where the redirect pointed isn't kept, and so isn't said."""
    found = re.search(r"\b(3\d\d)\b", str(error))
    status = int(found.group(1)) if found else None
    return PrivateModeError(f"the reply wasn't sealed by the enclave (HTTP {status or '3xx'}); refused", status)


def private_ids_in(body: object) -> list[str]:
    """The private/ model ids in the relay's list, as JSON."""
    items = body.get("data") if isinstance(body, dict) else None
    return sorted(str(m["id"]) for m in items or []
                  if isinstance(m, dict) and isinstance(m.get("id"), str) and is_private_mode(m["id"]))


def offered(model_id: str, ids: list[str]) -> bool | None:
    """Whether the relay's list still has `model_id`: NanoGPT retires Private Mode models
    (private/glm-5-3-flash, Oct 2026). Its dotted alias is the same model, a :thinking one is
    not. None when the list is empty, which is a list that couldn't be read."""
    if not ids:
        return None
    key = norm_id(model_id)
    return any(norm_id(i) == key for i in ids)


def _reading(**options) -> dict:
    """What every client of the relay is made with: only gzip and deflate asked for, its answers read
    only so far (llm/client.py capped_lines), and the app's fixed User-Agent, which names no library,
    runtime or version (httpx's own said "python-httpx/0.28.1"; secure_http.USER_AGENT)."""
    return {"headers": {"Accept-Encoding": ACCEPT_ENCODING, "User-Agent": USER_AGENT},
            "event_hooks": {"response": [capped_lines]}, **options}


def offers_private_mode(base_url: str) -> bool:
    return (urlparse(base_url).hostname or "").lower() in PRIVATE_HOSTS


def relay_url(base_url: str) -> str:
    """The relay's address, without a user name and password written into the provider's:
    NanoGPT's relay takes the API key, never those."""
    parsed = urlparse(netguard.without_password(base_url))
    return f"{parsed.scheme}://{parsed.netloc}{RELAY_PATH}"


@dataclass(frozen=True)
class Attestation:
    enclave: str
    hardware: str
    measurement: str
    release_digest: str
    release_tag: str
    latest_release: str   # set when a newer release than the attested one exists
    latest_checked: bool
    hpke_key_sha256: str
    verified_at: float
    # Who carried it: "nanogpt-private" (NanoGPT's relay), or "tinfoil" (Tinfoil's own API,
    # llm/tinfoil_direct.py, whose connection is pinned to the attested TLS key)
    service: str = "nanogpt-private"
    # The suite the key seals with (llm/tinfoil_v3.py): "x25519" (NanoGPT's relay's key), or
    # "mlkem768-x25519", post-quantum (Tinfoil V3's hpke-pq key, on the direct path)
    sealing: str = X25519
    # Until when the attestation vouches for the key, where it says (Tinfoil's V3 freshness
    # deadline, ISO 8601 in UTC): set only for a V3 attestation, checked on this computer
    expires_at: str = ""

    @property
    def suite(self) -> str:
        """The sealing suite, in words: post-quantum or not."""
        return SUITE_WORDS.get(self.sealing, self.sealing)

    @property
    def what(self) -> str:
        """What was attested, and what is someone's word, plainly (SealedLore's words for Tinfoil
        direct): "" for NanoGPT's relay, whose words the app says itself."""
        if self.service != "tinfoil":
            return ""
        release = self.release_tag or f"release {self.release_digest[:12]}"
        when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(self.verified_at))
        return (f"Attested: Tinfoil's router enclave at {self.enclave}, running {ROUTER_REPO} {release}, built "
                "from its public source by its release workflow (the build's Sigstore record), measured by "
                f"{self.hardware or 'its hardware'}: Tinfoil's V3 attestation, checked on this computer ({when} "
                f"UTC). Your text is sealed on this computer to that enclave's key, {self.suite}, over a "
                "connection pinned to its attested TLS key. Tinfoil sees your account, the model, timing, sizes "
                "and cost, never the text. That the router hands your request only to attested model enclaves "
                "is the router's published code, not checked by this app.")

    @property
    def summary(self) -> str:
        release = self.release_tag or f"release {self.release_digest[:12]}"
        if self.expires_at:
            until = self.expires_at.replace("T", " ")[:16]
            return (f"{self.enclave} runs {ROUTER_REPO} {release}, measured by {self.hardware}: Tinfoil's V3 "
                    f"attestation, checked on this computer, holds until {until} UTC; sealed with {self.suite}")
        if self.latest_release:
            currency = f"older than the latest ({self.latest_release})"
        elif self.latest_checked:
            currency = "latest release"
        else:
            currency = "latest release couldn't be checked"
        return (f"{self.enclave} runs {ROUTER_REPO} {release} ({currency}), measured by {self.hardware}; "
                f"sealed with {self.suite}")

    def to_dict(self) -> dict:
        return {**asdict(self), "summary": self.summary, "what": self.what, "suite": self.suite,
                "post_quantum": self.sealing == MLKEM768_X25519}


@dataclass(frozen=True)
class Verified:
    hpke_public_key: str
    enclave: str
    attestation: Attestation
    # The sha256 of the enclave's TLS key (its SubjectPublicKeyInfo, DER, in lowercase hex), as the
    # attestation binds it: what a direct connection pins to (llm/tinfoil_direct.py TlsPin)
    tls_public_key: str = ""
    # The suite the key seals with (llm/tinfoil_v3.py): NanoGPT's relay's key is X25519
    sealing: str = X25519
    # When the attestation stops vouching for the key, where it says (Tinfoil V3's freshness
    # deadline): reused no later, however recent (`Enclave.current`)
    expires_at: datetime | None = None


def _hardware(document: dict) -> str:
    kind = str(((document.get("enclaveMeasurement") or {}).get("measurement") or {}).get("type"))
    if "sev-snp" in kind:
        return "AMD SEV-SNP"
    if "tdx" in kind:
        return "Intel TDX"
    return kind


def tinfoil_verify(relay: str, cache_secret: str, *, base_url: str | None = None, enclave: str = "",
                   service: str = "nanogpt-private") -> Verified:
    """Attest Tinfoil's router from the attestation bundle `relay` serves: NanoGPT's relay, with
    tinfoil 0.15.0 (Tinfoil's own API is attested with its V3 document instead, by tinfoil 0.16.1 in a
    process of its own: tinfoil_direct.v3_verify; `base_url`, `enclave` and `service` are for a bundle
    service of Tinfoil's, which nothing asks any more). Never a router looked up by the SDK (its
    get_router_address fetches with plain urllib, outside the guard): a bundle names its enclave.
    Blocking network I/O: run in a thread. The SDK's own fetches (the release and its Sigstore
    bundle, AMD's and Intel's collateral) follow no redirect off https, nor one from the internet
    into this network, nor one to an address the app wouldn't use (netguard.check), and read a
    reply only so far (llm/sdk_guard.py)."""
    from tinfoil import SecureClient
    from tinfoil.github import fetch_latest_release

    sdk_guard.guard(netguard.is_local, check=netguard.check, user_agent=USER_AGENT)
    # The cache secret is passed explicitly, or the SDK would create one under ~/.tinfoil;
    # this client only verifies, it never sends a request.
    client = SecureClient(enclave=enclave, base_url=(base_url or relay) + "/", attestation_bundle_url=relay,
                          transport="ehbp", user_cache_secret=cache_secret)
    truth = client.verify()
    document = client.get_verification_document().to_dict()
    steps = document.get("steps") or {}
    incomplete = [s for s in REQUIRED_STEPS if (steps.get(s) or {}).get("status") != "success"]
    if document.get("securityVerified") is not True or incomplete or not truth.hpke_public_key:
        raise PrivateModeError("the enclave's attestation was incomplete"
                               + (f" ({', '.join(incomplete)} did not succeed)" if incomplete else ""))
    digest = document.get("releaseDigest") or truth.digest
    tag, latest, checked = str(document.get("releaseTag") or ""), "", False
    try:
        release = fetch_latest_release(ROUTER_REPO)
        checked = True
        if release.digest == digest:
            tag = tag or release.tag
        else:
            latest = release.tag
    except Exception:  # noqa: BLE001 - reported, never fatal
        pass
    # the TLS key the report binds, as the SDK read it
    tls = str(document.get("tlsPublicKey") or getattr(truth, "public_key", "") or "")
    return Verified(
        hpke_public_key=truth.hpke_public_key,
        enclave=client.enclave,
        tls_public_key=tls.strip().lower(),
        attestation=Attestation(
            enclave=client.enclave, hardware=_hardware(document),
            measurement=str(document.get("enclaveFingerprint") or ""), release_digest=digest,
            release_tag=tag, latest_release=latest, latest_checked=checked,
            hpke_key_sha256=hashlib.sha256(truth.hpke_public_key.encode()).hexdigest(),
            verified_at=time.time(), service=service),
    )


Verifier = Callable[[str, str], Verified]


async def on_own_thread(seconds: float, work: Callable[[], Verified], refusal: str) -> Verified:
    """`work` on a daemon thread of its own, awaited without holding up the event loop for at most
    `seconds`: what it returns or raised, or PrivateModeError(`refusal`) once the time is up.
    Then, or when the wait is cancelled, the thread is left to finish on its own, and nothing it
    brings is used. Not asyncio.to_thread: its workers are joined as Python exits, with no limit,
    and asyncio.run waits minutes for them."""
    loop = asyncio.get_running_loop()
    done: asyncio.Future = loop.create_future()

    def settle(ok: bool, value) -> None:
        if not done.done():
            if ok:
                done.set_result(value)
            else:
                done.set_exception(value)

    def run() -> None:
        try:
            ok, value = True, work()
        except Exception as e:  # noqa: BLE001 - handed to the caller
            ok, value = False, e
        try:
            loop.call_soon_threadsafe(settle, ok, value)
        except RuntimeError:
            pass                        # the loop has closed: nobody to hand it to

    threading.Thread(target=run, name="private-mode-attest", daemon=True).start()
    try:
        return await asyncio.wait_for(done, seconds)
    except asyncio.TimeoutError:
        raise PrivateModeError(refusal) from None


class Enclave:
    """The attested enclave one provider seals to; re-attests when stale or rotated."""

    def __init__(self, relay: str, verifier: Verifier = tinfoil_verify,
                 clock: Callable[[], float] = since_boot, on_attested: Callable[[Attestation], None] | None = None,
                 wall: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.relay = relay
        # The time of day, for a deadline the attestation itself names (`Verified.expires_at`)
        self._wall = wall
        # Told each new attestation, for an app's log (and an older release, for the user: DA Vibe Manager's)
        self._on_attested = on_attested
        # Ours, not NanoGPT's: see the module docstring. In memory only.
        self.cache_secret = secrets.token_hex(32)
        self._verifier = verifier
        self._clock = clock
        self._lock = asyncio.Lock()
        self._verified: Verified | None = None
        self._at = 0.0
        # The relay's list of Private Mode models, read when a model is first attested or sent
        # to and kept as long as an attestation is: a retired model never reaches the preflight.
        self._ids: list[str] = []
        self._ids_at = 0.0
        self._ids_lock = asyncio.Lock()

    @property
    def attestation(self) -> Attestation | None:
        return self._verified.attestation if self._verified else None

    async def current(self, fresh: bool = False) -> Verified:
        """The enclave as attested: now, when the last attestation is MAX_AGE_SECONDS old, or past
        the deadline it names itself (`Verified.expires_at`), or `fresh` asks for one (Re-check,
        which until Nov 2026 showed the kept one again for five minutes, having checked nothing).
        One that fails leaves none kept."""
        async with self._lock:
            kept = self._verified is not None and 0 <= self._clock() - self._at < MAX_AGE_SECONDS
            if kept and self._verified.expires_at is not None:
                kept = self._wall() < self._verified.expires_at
            if fresh or not kept:
                self._verified = None
                try:
                    self._verified = await on_own_thread(
                        ATTEST_SECONDS, lambda: self._verifier(self.relay, self.cache_secret),
                        f"the private model's enclave wasn't attested within {ATTEST_SECONDS / 60:g} minutes; "
                        "nothing was sent")
                except PrivateModeError:
                    raise
                except Exception as e:  # noqa: BLE001 - the SDK's own errors
                    # the SDK's errors can quote the bundle, which came through the relay; a redirect the
                    # guard refused says why, where sigstore says only "Failed to refresh TUF metadata"
                    refused = sdk_guard.not_followed(e)
                    why = f" ({relay_said(refused, 500)})" if refused and refused not in str(e) else ""
                    raise PrivateModeError(f"the private model's enclave couldn't be attested: "
                                           f"{relay_said(str(e), 500)}{why}; nothing was sent") from e
                self._at = self._clock()
                if self._on_attested:
                    try:
                        self._on_attested(self._verified.attestation)
                    except Exception:  # noqa: BLE001 - only its report
                        pass
            return self._verified

    def invalidate(self, verified: Verified | None = None) -> None:
        if verified is None or self._verified is verified:
            self._verified = None

    async def private_ids(self, read: Callable[[], Awaitable[list[str]]], fresh: bool = False) -> list[str]:
        """The relay's Private Mode list, read with `read` once it is MAX_AGE_SECONDS old (or
        `fresh`, after the relay refused a model). [] when it couldn't be read, and that is
        not kept: the next call reads again."""
        async with self._ids_lock:
            if fresh or not self._ids or not 0 <= self._clock() - self._ids_at < MAX_AGE_SECONDS:
                self._ids = await read()
                self._ids_at = self._clock()
            return self._ids


def environment_proxy(url: str) -> str | None:
    """The proxy the environment names for `url` (HTTPS_PROXY, ALL_PROXY and the like, NO_PROXY
    honoured), as the relay's other requests read it: the preflight, the model list and the
    attestation's fetches go through it. None when there is none, or `url`'s host is exempt.

    httpx reads no proxy from the environment for a client given a transport of its own, so the
    sealed request is told it here: until Nov 2026 it alone of the relay's requests went direct,
    from this machine's own address, beside a preflight that had gone through the proxy (DA
    Assistant's sealed.py and proxy.for_url, Nov 2026)."""
    import urllib.request

    parsed = urlparse(url)
    if urllib.request.proxy_bypass_environment(parsed.hostname or ""):
        return None
    found = urllib.request.getproxies_environment()
    chosen = found.get(parsed.scheme.lower()) or found.get("all")
    if not chosen:
        return None
    return chosen if "://" in chosen else f"http://{chosen}"


def sealing_transport(public_key_hex: str, proxy: str | None = None) -> httpx.AsyncBaseTransport:
    """EHBP sealing to the attested key, over a transport that goes through `proxy`, when there
    is one (`environment_proxy`), and sends nothing EHBP didn't seal (`_NonEmptyBodyTransport`)."""
    from ehbp import AsyncEHBPTransport

    return AsyncEHBPTransport.from_public_key_hex(public_key_hex, inner=_NonEmptyBodyTransport(proxy=proxy))


class _NonEmptyBodyTransport(httpx.AsyncHTTPTransport):
    """EHBP passes empty bodies through unsealed; we never send one to the enclave."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        from ehbp.protocol import ENCAPSULATED_KEY_HEADER

        if ENCAPSULATED_KEY_HEADER not in request.headers:  # httpx headers are case-insensitive
            raise PrivateModeError("refusing to send an unsealed request to the enclave")
        return await super().handle_async_request(request)


def _with_reasoning(msgs: list[dict], messages: list[dict]) -> list[dict]:
    """`msgs` (openai_messages of `messages`) with each earlier assistant message's reasoning back on it as
    `reasoning_content`, as the proxy keeps it for Kimi K3 and GLM-5.3 (its
    normalizePrivateModeKimiK3ReasoningFromMessages): what the app kept of that reply's own reasoning (the
    engine's `reasoning_content` on the message), nothing made up. openai_messages keeps every assistant
    message, in order."""
    kept = iter([m.get("reasoning_content") for m in messages if m.get("role") == "assistant"])
    out = []
    for m in msgs:
        if m.get("role") == "assistant":
            reasoning = next(kept, None)
            if isinstance(reasoning, str) and reasoning:
                m = {**m, "reasoning_content": reasoning}
        out.append(m)
    return out


def shape_body(model: str, upstream: str, messages: list[dict], tools: list[dict] | None,
               cache_secret: str, params: dict | None = None) -> dict:
    """The body Tinfoil's router takes, shaped for each model family as the proxy shapes it (its
    requestTransforms.js), by SealedLore's rules (providers/private_mode.py shape_body): each model
    reasons as much as the technician asked, never more, and as little as it can for "none".
    `params["reasoning_effort"]` is the level asked (llm/params.py EFFORTS), as chosen; none at all is
    the model's own default."""
    msgs = []
    for m in openai_messages(messages):
        if m.get("role") == "assistant":
            m = {k: v for k, v in m.items() if k not in _ASSISTANT_REASONING_FIELDS}
        msgs.append(m)
    body: dict = {"model": upstream, "messages": msgs, "stream": True,
                  "stream_options": {"include_usage": True}}
    if tools:
        body["tools"] = tools
        body["tool_choice"] = "auto"
    body.update(params or {})
    effort = str((params or {}).get("reasoning_effort") or "").strip().lower()
    if upstream.startswith("glm-5"):
        # GLM-5.x always reasons: thinking can't be turned off (thinking false was ignored, live, Dec
        # 2026), and its level goes at the top level, low for "none". Until Dec 2026 "none" was sent as
        # it was, with thinking false, and it reasoned at its default, max. Its earlier reasoning stays
        # in the history, as the proxy keeps it.
        body["chat_template_kwargs"] = {"thinking": True}
        body.pop("reasoning_effort", None)
        if effort:
            body["reasoning_effort"] = _GLM_EFFORT.get(effort, "high")
        body["messages"] = _with_reasoning(msgs, messages)
    elif upstream.startswith("kimi"):
        # Kimi K3 and K3.1 Pro (proxy 0.2.29 on, applyPrivateModeKimiK3RequestParams): its template fixes
        # its own sampling, it always reasons, at low, high or max at the top level, and it is given the
        # proxy's output allowance when none is asked. Its earlier reasoning stays in the history. Until
        # Dec 2026 it was sent the technician's sampling and every level as it was.
        for field in ("temperature", "top_p", "frequency_penalty", "presence_penalty", "n", "logit_bias",
                      "reasoning_effort"):
            body.pop(field, None)
        if effort:
            body["reasoning_effort"] = _GLM_EFFORT.get(effort, "high")
        if "max_tokens" not in body:
            # 65,536 at max, and sent no level: its own default is max, as the proxy takes it
            at_max = body.get("reasoning_effort", "max") == "max"
            body["max_tokens"] = KIMI_MAX_TOKENS_AT_MAX if at_max else KIMI_MAX_TOKENS
        body["messages"] = _with_reasoning(msgs, messages)
    elif upstream.startswith("deepseek-v4"):
        # DeepSeek V4.x: thinking in the template, on when reasoning is asked (any level but "none") or
        # for a :thinking model, and then its level there too; nothing about it at the top level. Until
        # Dec 2026 only a top-level effort was sent, and its template's default doesn't think.
        # DeepSeek V4.1 Flash 1214 takes high and max as given, where the others' high and max are
        # their xhigh (proxy 0.2.35, normalizeDeepSeekV4ReasoningEffort, for that upstream exactly).
        thinking = (bool(effort) and effort != "none") or model.endswith(":thinking")
        body.pop("reasoning_effort", None)
        body["chat_template_kwargs"] = {"thinking": thinking}
        if thinking and effort:
            as_given = upstream == "deepseek-v4-1-flash-1214" and effort in ("high", "max")
            body["chat_template_kwargs"]["reasoning_effort"] = effort if as_given else (
                "low" if effort in ("low", "minimal") else "high" if effort == "medium" else "xhigh")
    elif upstream.startswith("gemma"):
        # Gemma 4: thinking in the template, on for the :thinking model, or when reasoning is asked above
        # low; nothing about it at the top level. Both private ids are one upstream model, and until Dec
        # 2026 they were sent alike.
        body.pop("reasoning_effort", None)
        body["chat_template_kwargs"] = {
            "enable_thinking": model.endswith(":thinking") or effort not in ("", "none", "minimal", "low")}
    elif upstream.startswith("inkling"):
        # Inkling 2 Small (proxy 0.2.32, inklingReasoning.js): its effort goes in the template, "none"
        # when not reasoning ("none", or no level asked), a level it names as asked, "high" for one it
        # doesn't name, and nothing about reasoning or thinking beside it. Its effort asked only at the
        # top level, which isn't its control, it would reason at high on every call (until Dec 2026).
        for field in ("reasoning_effort", "reasoning", "thinking", "enable_thinking"):
            body.pop(field, None)
        body["chat_template_kwargs"] = {
            "reasoning_effort": "none" if not effort else effort if effort in _INKLING_EFFORTS else "high"}
    body = {k: v for k, v in body.items() if k in ALLOWED_FIELDS}
    body[CACHE_SECRET_FIELD] = cache_secret  # sealed with the body; never seen by NanoGPT
    return body


class PrivateModeClient:
    """Same streaming interface as LLMClient, but every request is sealed to an attested enclave."""

    def __init__(self, base_url: str, api_key: str | None, enclave: Enclave,
                 transport_factory: Callable[[str, str | None], httpx.AsyncBaseTransport] = sealing_transport,
                 plain_http: httpx.AsyncClient | None = None):
        if not offers_private_mode(base_url):
            raise PrivateModeError(f"{netguard.shown(base_url)} does not offer NanoGPT Private Mode")
        # https, and a key a header can carry, before anything is fetched with it (DA Vibe Manager's copy)
        netguard.check(base_url)
        if not api_key:
            raise PrivateModeError("An API key is required for Private Mode.")
        netguard.check_key(api_key, urlparse(base_url).hostname or "the provider")
        self.enclave = enclave
        self._api_key = api_key
        self._transport_factory = transport_factory
        self._plain = plain_http
        self.last_usage: dict | None = None     # the last `complete`'s
        self.last_sealing: str | None = None    # the suite the last request was sealed with, for the call log

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"}

    async def attest(self, model: str = "", fresh: bool = False) -> Attestation:
        """Attest the enclave. With `model`, first make sure NanoGPT still offers it: the enclave
        is Tinfoil's router whatever the model, so a retired one would attest. `fresh`: attested
        now, whatever attestation is kept (Re-check: `Enclave.current`)."""
        if model:
            await self.check_offered(model)
        return (await self.enclave.current(fresh)).attestation

    async def _read_private_ids(self) -> list[str]:
        """NanoGPT's list of Private Mode models: public, so no key is sent. [] when it can't
        be read."""
        client = self._plain or httpx.AsyncClient(**_reading(timeout=PREFLIGHT_TIMEOUT_SECONDS))
        try:
            resp = await client.get(self.enclave.relay + "/models", headers={"Accept": "application/json"})
            return private_ids_in(loads(resp.content)) if resp.status_code < 400 else []
        except (httpx.HTTPError, ValueError, ProviderError):
            return []
        finally:
            if self._plain is None:
                await client.aclose()

    async def check_offered(self, model: str, fresh: bool = False, status_code: int | None = None,
                            body: str = "") -> None:
        """Raise ModelRetired, naming what is offered instead, if NanoGPT has retired `model`.
        A list that can't be read claims nothing: the preflight still refuses a model that is
        gone."""
        ids = await self.enclave.private_ids(self._read_private_ids, fresh=fresh)
        if offered(model, ids) is False:
            raise ModelRetired(model, ids, status_code, body)

    async def _preflight(self, model: str, body_bytes: int) -> tuple[str, str]:
        client = self._plain or httpx.AsyncClient(**_reading(timeout=PREFLIGHT_TIMEOUT_SECONDS))
        try:
            resp = await client.post(self.enclave.relay + "/preflight",
                                     json={"model": model, "requestBodyBytes": body_bytes},
                                     headers=self._headers())
        except (httpx.HTTPError, ProviderError) as e:
            raise PrivateModeError(f"NanoGPT's Private Mode check failed: {relay_said(str(e), 300)}") from e
        finally:
            if self._plain is None:
                await client.aclose()
        if resp.status_code >= 400:
            # Every path's backstop (a model retired since the list was read): say why, not
            # just that it was refused.
            await self.check_offered(model, fresh=True, status_code=resp.status_code, body=resp.text)
            why = not_again(resp.text)
            refused = PrivateModeError(f"NanoGPT refused the Private Mode request (HTTP {resp.status_code}): "
                                       f"{why or relay_said(resp.text, 300)}", resp.status_code, resp.text)
            refused.final = bool(why)
            raise refused
        try:
            data = loads(resp.content)
        except ValueError as e:
            raise PrivateModeError("NanoGPT's Private Mode check wasn't JSON") from e
        if not isinstance(data, dict):
            raise PrivateModeError("NanoGPT's Private Mode check didn't say where to send the request")
        scope = str(data.get("cacheScope") or "").strip()
        upstream = str(data.get("upstreamModel") or "").strip()
        # 64 hexadecimal characters, as the proxy holds it (its preflight.js): until Dec 2026 the
        # length alone was checked
        if not re.fullmatch(r"[0-9a-fA-F]{64}", scope) or not upstream:
            raise PrivateModeError("NanoGPT's Private Mode check didn't say where to send the request")
        return scope, upstream

    async def stream(self, model: str, messages: list[dict], tools: list[dict] | None = None,
                     params: dict | None = None, *, opened: bool = False) -> AsyncIterator[tuple[str, object]]:
        """Yield ("text"|"reasoning", str) deltas, then ("done", TurnResult). With `opened`, ("open",
        None) first, once the enclave's sealed reply has begun: for a caller that answers its own
        caller then (DA Vibe Manager's gateway, as its LLMClient's streams do)."""
        if not is_private_mode(model):
            raise PrivateModeError(f"{model} isn't a Private Mode model; nothing was sent")
        await self.check_offered(model)
        for attempt in (0, 1):
            started = False
            verified = await self.enclave.current()  # attested before anything, even the charge
            self.last_sealing = verified.sealing
            # Loaded already, by the verifier on its thread (tinfoil imports ehbp): nothing of
            # the SDK is imported on the event loop.
            from ehbp import EHBPError, KeyConfigMismatchError, UnexpectedRedirectError
            try:
                async for event in self._one_request(model, messages, tools, verified, params, opened):
                    started = started or event[0] != "open"     # nothing of the reply yet: it may be asked again
                    yield event
                return
            except KeyConfigMismatchError as e:
                if started or attempt:
                    # its title is the relay's: the 422 that says so isn't sealed
                    raise PrivateModeError(f"the enclave refused our key twice: {relay_said(str(e))}") from e
            except PrivateModeError as e:
                missing_seal = (e.status_code == 400 and "missing_encrypted_body_header" in e.body
                                and not e.through_enclave)
                if started or attempt or not missing_seal:
                    raise
            except UnexpectedRedirectError as e:
                raise redirect_refused(e) from e
            except EHBPError as e:
                raise PrivateModeError(f"the encrypted reply couldn't be opened: {e}") from e
            self.enclave.invalidate(verified)  # key rotated: attest again and retry once

    async def _one_request(self, model: str, messages: list[dict], tools: list[dict] | None,
                           verified: Verified, params: dict | None = None,
                           opened: bool = False) -> AsyncIterator[tuple[str, object]]:
        probe = shape_body(model, model, messages, tools, self.enclave.cache_secret, params)
        scope, upstream = await self._preflight(model, len(json.dumps(probe).encode()))
        body = shape_body(model, upstream, messages, tools, self.enclave.cache_secret, params)
        headers = {
            **self._headers(),
            "Accept": "text/event-stream",
            "x-nanogpt-private-model": model,
            "x-nanogpt-private-stream": "true",
            "x-nanogpt-private-cache-scope": hashlib.sha256(scope.encode()).hexdigest(),
            "x-query-source": "api",
            ENCLAVE_URL_HEADER: f"https://{verified.enclave}",
        }
        acc = StreamAccumulator()
        saw_done = False
        # through the environment's proxy, as the preflight went (`environment_proxy`), read at each
        # request as httpx reads it for the others
        route = environment_proxy(self.enclave.relay)
        async with httpx.AsyncClient(transport=self._transport_factory(verified.hpke_public_key, route),
                                     **_reading(timeout=TIMEOUT_SECONDS, follow_redirects=False)) as client:
            async with client.stream("POST", self.enclave.relay + "/v1/chat/completions",
                                     json=body, headers=headers) as resp:
                from ehbp.protocol import RESPONSE_NONCE_HEADER
                if resp.status_code >= 400:
                    text = (await resp.aread()).decode(errors="replace")
                    # written by NanoGPT's relay, not the enclave: never sealed, so said as that, and short
                    why = not_again(text)
                    error = PrivateModeError(f"Private Mode request failed (HTTP {resp.status_code})"
                                             + (f": {why}" if why else "; NanoGPT's relay said (unauthenticated): "
                                                                       f"{relay_said(text)}"), resp.status_code, text)
                    error.final = bool(why)
                    # unless it carries the enclave's nonce: it came back the encrypted way, so the request may have
                    # run, and been paid for (the proxy's isMissingEncryptedBodyHeaderResponse won't resend it)
                    error.through_enclave = RESPONSE_NONCE_HEADER in resp.headers
                    raise error
                # Only a sealed reply counts: one the relay made itself (a 302 with an answer in it) would pass
                # for the enclave's. EHBP refuses a 3xx itself from 0.7.1 (`redirect_refused`); until then it
                # passed one through as it came, unsealed, and this was the only check.
                if not 200 <= resp.status_code < 300 or RESPONSE_NONCE_HEADER not in resp.headers:
                    raise PrivateModeError(f"the reply wasn't sealed by the enclave (HTTP {resp.status_code}); refused",
                                           resp.status_code)
                if resp.headers.get("x-nanogpt-private-mode") != "tinfoil":
                    raise PrivateModeError("the reply didn't come back through Private Mode; refused")
                if opened:
                    yield "open", None             # its reply has begun (`stream`'s `opened`)
                # split at an event stream's line ends alone, and no further than MAX_LINE_CHARS without
                # one (llm/client.py read_lines): httpx's aiter_lines also splits at U+2028 and U+0085,
                # which JSON leaves unescaped in a string, and holds a line however long it grows
                async for line in read_lines(resp.aiter_bytes(), url=resp.request.url):
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        saw_done = True
                        break
                    try:
                        parsed = loads(data)
                    except ValueError:
                        continue
                    if isinstance(parsed, dict) and parsed.get("error") and not parsed.get("choices"):
                        # the enclave stopped partway and said why (the context too long, say): said as it is
                        err = parsed["error"]
                        said = err.get("message") if isinstance(err, dict) else err
                        code = err.get("code") if isinstance(err, dict) else None
                        raise PrivateModeError(f"the model stopped: {str(said)[:300]}",
                                               code if isinstance(code, int) else None, data[:2000])
                    try:
                        chunk = ChatCompletionChunk.model_validate(parsed)
                    except ValueError:
                        continue
                    for event in acc.feed(chunk):
                        yield event
        result = acc.finish()
        if not (result.finish_reason and saw_done):
            raise PrivateModeError("the encrypted reply ended before it was complete")
        yield "done", result

    async def complete(self, model: str, messages: list[dict], params: dict | None = None) -> str:
        """The reply's text; what it cost on `last_usage` (DA Vibe Manager's Engine reads it)."""
        text = ""
        async for kind, val in self.stream(model, messages, params=params):
            if kind == "text":
                text += val
            elif kind == "done":
                self.last_usage = val.usage
        return text


async def list_private_models(base_url: str, http: httpx.AsyncClient | None = None) -> list[str]:
    """The relay's public list of Private Mode model ids (no key needed)."""
    netguard.check(base_url)
    client = http or httpx.AsyncClient(**_reading(timeout=30))
    try:
        resp = await client.get(relay_url(base_url) + "/models", headers={"Accept": "application/json"})
        resp.raise_for_status()
        return private_ids_in(loads(resp.content))
    finally:
        if http is None:
            await client.aclose()
