"""TEE verification against fixed vectors, mocked servers and one real captured attestation.

Ported from SealedLore (its tests/test_tee.py), with the same fixture (tests/data/tee_attestation.json)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import struct
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from davibemanager.llm import dcap, nras
from davibemanager.llm.ethsig import (
    address_of,
    keccak256,
    personal_hash,
    recover,
    recover_personal,
    sign,
)
from davibemanager.llm.secure_http import ProviderError
from davibemanager.llm.tee import (
    GPUS_LOOSE,
    OWN_ENCLAVE_UNCHECKED,
    NRAS_URL,
    RECEIPT_KEYS_LOOSE,
    TeeClient,
    TeeRefused,
    is_tee,
    what_was_attested,
)

KEY = 0xB25C7DB31FEED9122727BF0939DC769A96564B2DE4C4726D035B36ECF1E5B364
ADDRESS = "0x5ce9454909639D2D17A3F753ce7d93fa0b9aB12E"


def test_keccak_and_addresses_match_known_vectors():
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    assert address_of(1) == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    assert address_of(KEY) == ADDRESS


def test_a_signature_recovers_its_signer_and_only_its_signer():
    digest = personal_hash(b"req:resp")
    signature = sign(digest, KEY, 987654321)
    assert recover(digest, signature) == ADDRESS
    assert recover_personal("req:resp", signature.hex()) == ADDRESS
    assert recover(personal_hash(b"tampered"), signature) != ADDRESS


def jwt(claims: dict) -> str:
    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'ES384'})}.{part(claims)}.c2ln"


def fake_quote(report_data: bytes) -> str:
    """A version 4 TDX quote with every field in place and nothing signed: enough
    for parse_quote, and for tests that stand in for Intel's verification."""
    header = (
        struct.pack("<HHI", 4, dcap.ECDSA_P256, dcap.TDX_TEE_TYPE)
        + bytes(4)
        + dcap.INTEL_QE_VENDOR_ID
        + bytes(20)
    )
    body = bytes(520) + report_data
    inner = struct.pack("<HI", dcap.PCK_CHAIN, 0)
    cert = bytes(dcap.QE_REPORT_LEN) + bytes(64) + struct.pack("<H", 0) + inner
    signature_data = bytes(128) + struct.pack("<HI", dcap.QE_REPORT_DATA, len(cert)) + cert
    return (header + body + struct.pack("<I", len(signature_data)) + signature_data).hex()


UP_TO_DATE = dcap.Result(
    status="UpToDate", platform="UpToDate", qe="UpToDate", notes=["Intel's chain verifies"]
)


def tee_server(
    *,
    nonce_bound: bool = True,
    echo_nonce: bool = False,
    gpu: bool = True,
    signer: int = KEY,
    evidence: bool = True,
    attestation_status: int = 200,
    nras_status: int = 200,
):
    address = address_of(KEY).lower()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(NRAS_URL):
            if nras_status != 200:
                return httpx.Response(nras_status, text="NRAS says no")
            return httpx.Response(
                200, json=[["JWT", jwt({"x-nvidia-overall-att-result": gpu})], {}]
            )
        if "/tee/attestation" in url:
            if attestation_status != 200:
                return httpx.Response(attestation_status, text="no attestation")
            nonce = request.url.params["nonce"]
            report = (
                bytes.fromhex(address[2:])
                + bytes(12)
                + (bytes.fromhex(nonce) if nonce_bound else bytes(32))
            )
            return httpx.Response(
                200,
                json={
                    "signing_address": address,
                    # nano-gpt's JSON copy: never believed over the quote's bytes.
                    "attestation": {"report_data": report.hex()},
                    "nonce": nonce if echo_nonce else None,
                    "intel_quote": fake_quote(report),
                    "nvidia_payload": json.dumps(
                        {"evidence_list": [{"evidence": "e"}] if evidence else []}
                    ),
                },
            )
        if "/tee/signature/" in url:
            text = "aa:" + hashlib.sha256(STREAM).hexdigest()
            signature = sign(personal_hash(text.encode()), signer, 12345).hex()
            return httpx.Response(
                200, json={"text": text, "signature": signature, "signing_address": address}
            )
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def client_for(*, intel=UP_TO_DATE, nvidia=8, **server) -> TeeClient:
    """A TeeClient on the fake server, Intel's and NVIDIA's checks stood in for
    (a result to return, or an exception to raise); the real ones are checked
    against real evidence below."""

    def intel_verify(raw, session):
        if isinstance(intel, BaseException):
            raise intel
        return intel

    def nvidia_verify(answer, nonce, session):
        if isinstance(nvidia, BaseException):
            raise nvidia
        return nvidia

    return TeeClient(
        "https://nano-gpt.com/api/v1",
        "k",
        "TEE/x",
        client=tee_server(**server),
        intel=intel_verify,
        nvidia=nvidia_verify,
    )


def besides_receipts(result) -> list[str]:
    """The shortfalls other than the two nano-gpt's form always has: the receipt keys, and GPUs its quote
    doesn't commit to."""
    return [what for what in result.shortfalls if what not in (RECEIPT_KEYS_LOOSE, GPUS_LOOSE)]


def test_a_bound_quote_intel_and_nvidia_vouch_for_is_attested_its_receipt_keys_named():
    # The quote binds the signing key, as nano-gpt serves it (Nov 2026): the receipts' keys aren't in
    # it, which is said (SealedLore's: warn wherever it falls short).
    client = client_for()
    result = client.attest()
    # Its GPUs too (SealedLore's, Nov 11 2026): NVIDIA vouches for them, for our nonce, but the quote's report
    # data is the signing key and the nonce, nothing of the GPUs'.
    assert result.verified and result.shortfalls == [RECEIPT_KEYS_LOOSE, GPUS_LOOSE]
    assert (result.gpus, result.tcb_status, result.gpu_ok) == (8, "UpToDate", True)
    assert result.signing_address == address_of(KEY).lower()
    assert "binds the signing key to our nonce" in result.detail
    assert "vouches for 8 GPUs" in result.detail
    assert "the GPUs may be another machine's" in result.detail
    # No gateway report: the machine whose key signs, not known to be a gateway.
    assert result.attested == "enclave" and result.to_dict()["attested"] == "enclave"
    assert "Whether that machine runs the model itself" in what_was_attested(result)
    # Its reply is signed by the attested key, for the bytes that came: with no receipt, or none to compare,
    # nothing is said.
    with pytest.raises(ProviderError, match="no receipt"):
        client.verify_reply("req_1", body_hash=streamed())
    whole = receipt_client()
    assert whole.verify_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) is True
    with pytest.raises(ProviderError, match="didn't arrive whole"):
        whole.verify_reply("req_9", sent_at=SENT, receipt_id="rcpt-1")


def test_a_nonce_merely_echoed_back_is_refused():
    """The old fallback: a nonce in nano-gpt's JSON proves nothing."""
    with pytest.raises(TeeRefused, match="didn't bind"):
        client_for(nonce_bound=False, echo_nonce=True).attest()


def test_a_quote_intel_does_not_vouch_for_is_refused():
    with pytest.raises(TeeRefused, match="failed verification: .*revoked"):
        client_for(intel=dcap.DcapError("the PCK certificate has been revoked")).attest()
    with pytest.raises(TeeRefused, match="debug TD"):
        client_for(intel=dcap.DcapError("it is a debug TD")).attest()


def test_what_couldnt_be_checked_or_isnt_current_is_partial_and_named():
    stale = dcap.Result(status="OutOfDate", platform="OutOfDate", qe="UpToDate")
    assert besides_receipts(client_for(intel=stale).attest()) == ["Intel TCB OutOfDate"]
    unchecked = client_for(intel=dcap.Result(collateral=False)).attest()
    assert unchecked.level == "partial" and besides_receipts(unchecked) == ["Intel TCB unchecked"]
    no_gpu = client_for(evidence=False).attest()
    assert no_gpu.level == "partial" and no_gpu.gpu_ok is None
    assert besides_receipts(no_gpu) == ["no GPU evidence"]


def test_nvidia_unreachable_is_partial_and_nvidia_rejecting_is_refused():
    down = client_for(nras_status=503).attest()
    assert down.level == "partial" and besides_receipts(down) == ["GPUs unverified"]
    assert "couldn't be reached" in down.detail
    keys = client_for(nvidia=nras.KeysUnavailable("keys could not be fetched")).attest()
    assert besides_receipts(keys) == ["NVIDIA signature unchecked"]
    with pytest.raises(TeeRefused, match="NVIDIA rejected"):
        client_for(nras_status=400).attest()
    # A verdict that says no without NVIDIA's keys: nras.verify refuses it (see
    # test_with_nvidias_keys_out_of_reach_a_verdict_that_says_no_is_refused). The copy of llm/tee.py
    # read the verdict again itself until it became DA Toolkit's (Nov 2026).
    with pytest.raises(TeeRefused, match="GPU attestation failed: .*nonce"):
        client_for(nvidia=nras.NrasError("not made for this request's nonce")).attest()


def test_no_attestation_is_refused():
    with pytest.raises(TeeRefused, match="offers no attestation"):
        client_for(attestation_status=400).attest()


def test_a_reply_signed_by_another_key_fails():
    client = client_for(signer=1)
    client.attest()
    assert client.verify_reply("req_1") is False


# --- real evidence: Intel's and NVIDIA's own signatures ---------------------------------

FIXTURE = Path(__file__).parent / "data" / "tee_attestation.json"


def fixture_server(fixture: dict, *, intel_status: int = 200, jwks: dict | None = None, extra: dict | None = None):
    """One real attestation, captured live from TEE/glm-5.3-flash with Intel's
    collateral and NVIDIA's answer and keys exactly as they came (in the author's
    AI-Assistant app, Sept 26 2026; the same nano-gpt endpoint)."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        params = dict(request.url.params)
        if "/tee/attestation" in url:
            return httpx.Response(
                200,
                json={
                    "signing_address": fixture["signing_address"],
                    "intel_quote": fixture["intel_quote"],
                    "nvidia_payload": json.dumps(
                        {"nonce": fixture["nonce"], "evidence_list": [{"evidence": "e"}]}
                    ),
                    **(extra or {}),
                },
            )
        if url == NRAS_URL:
            return httpx.Response(200, json=fixture["nras_answer"])
        if url == nras.JWKS_URL:
            return httpx.Response(200, json=fixture["jwks"] if jwks is None else jwks)
        for item in fixture["collateral"]:
            if item["url"] == url and (item["params"] or {}) == params:
                if intel_status != 200:
                    return httpx.Response(intel_status)
                return httpx.Response(
                    item["status"],
                    content=base64.b64decode(item["body"]),
                    headers=item["headers"],
                )
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture
def real():
    fixture = json.loads(FIXTURE.read_text())
    dcap._cache.clear()
    nras._keys.update(at=0.0, keys={})
    yield fixture
    dcap._cache.clear()
    nras._keys.update(at=0.0, keys={})


def at(fixture: dict) -> datetime:
    return datetime.fromtimestamp(fixture["now"], UTC)


def intel(fixture: dict, raw: bytes | None = None, **server) -> dcap.Result:
    quote = raw or bytes.fromhex(fixture["intel_quote"])
    return dcap.verify(quote, fixture_server(fixture, **server), now=at(fixture))


def nvidia(fixture: dict, answer=None, nonce=None, now=None, **server) -> int:
    return nras.verify(
        answer or fixture["nras_answer"],
        nonce or fixture["nonce"],
        fixture_server(fixture, **server),
        now=now or fixture["now"],
    )


def test_the_quote_verifies_up_to_intels_root_and_is_current(real):
    result = intel(real)
    assert result.collateral and result.status == "UpToDate"
    assert (result.platform, result.module, result.qe) == ("UpToDate",) * 3
    assert result.fmspc == "20a06f000000"


def test_a_changed_report_breaks_the_quotes_signature(real):
    tampered = bytearray(bytes.fromhex(real["intel_quote"]))
    tampered[dcap.HEADER_LEN + 520] ^= 1  # the report data: the signing key
    with pytest.raises(dcap.DcapError, match="quote's signature"):
        intel(real, bytes(tampered))


def test_a_debug_td_is_refused(real):
    debug = bytearray(bytes.fromhex(real["intel_quote"]))
    debug[dcap.HEADER_LEN + 120] |= 0x01  # TDATTRIBUTES.DEBUG
    with pytest.raises(dcap.DcapError, match="debug TD"):
        intel(real, bytes(debug))


def test_a_chain_to_any_other_root_is_refused(real, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(x509.NameOID.COMMON_NAME, "Intel SGX Root CA"),
            x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Intel Corporation"),
            x509.NameAttribute(x509.NameOID.LOCALITY_NAME, "Santa Clara"),
            x509.NameAttribute(x509.NameOID.STATE_OR_PROVINCE_NAME, "CA"),
            x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "US"),
        ]
    )
    impostor = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2018, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2049, 1, 1, tzinfo=UTC))
        .sign(key, hashes.SHA256())
    )
    monkeypatch.setattr(dcap, "intel_root", lambda: impostor)
    with pytest.raises(dcap.DcapError, match="signature does not verify"):
        intel(real)


def test_a_revocation_list_intel_did_not_sign_is_refused(real):
    forged = json.loads(json.dumps(real))
    crl = bytearray(base64.b64decode(forged["collateral"][0]["body"]))
    crl[-5] ^= 1  # inside the CRL's signature
    forged["collateral"][0]["body"] = base64.b64encode(bytes(crl)).decode()
    with pytest.raises(dcap.DcapError, match="CRL is not signed"):
        intel(forged)


def test_tcb_information_intel_did_not_sign_is_refused(real):
    forged = json.loads(json.dumps(real))
    body = base64.b64decode(forged["collateral"][2]["body"]).decode()
    body = body.replace('"tcbEvaluationDataNumber":', '"tcbEvaluationDataNumber":1', 1)
    forged["collateral"][2]["body"] = base64.b64encode(body.encode()).decode()
    with pytest.raises(dcap.DcapError, match="signature on its tcbInfo"):
        intel(forged)


def test_intels_collateral_out_of_reach_is_reported_not_passed(real):
    result = intel(real, intel_status=503)
    assert not result.collateral and result.status == ""
    assert "could not be fetched" in result.notes[-1]


def test_nvidias_verdict_verifies_for_every_gpu(real):
    assert nvidia(real) == 8


def test_a_verdict_for_another_nonce_is_refused(real):
    with pytest.raises(nras.NrasError, match="nonce"):
        nvidia(real, nonce="00" * 32)


def test_an_old_verdict_is_refused(real):
    with pytest.raises(nras.NrasError, match="validity window"):
        nvidia(real, now=real["now"] + 86400)


def test_edited_claims_break_nvidias_signature(real):
    answer = json.loads(json.dumps(real["nras_answer"]))
    header, claims, signature = answer[0][1].split(".")
    decoded = json.loads(base64.urlsafe_b64decode(claims + "=="))
    decoded["jti"] = "replayed"
    claims = base64.urlsafe_b64encode(json.dumps(decoded).encode()).decode().rstrip("=")
    answer[0][1] = f"{header}.{claims}.{signature}"
    with pytest.raises(nras.NrasError, match="signature does not verify"):
        nvidia(real, answer)


def test_a_gpu_token_swapped_for_another_is_refused(real):
    answer = json.loads(json.dumps(real["nras_answer"]))
    gpus = sorted(answer[1])
    answer[1][gpus[0]] = answer[1][gpus[1]]
    with pytest.raises(nras.NrasError, match="not the one"):
        nvidia(real, answer)


def test_a_key_nvidia_does_not_publish_is_refused(real):
    with pytest.raises(nras.NrasError, match="does not publish"):
        nvidia(real, jwks={"keys": []})


def test_the_whole_real_attestation_holds_with_only_its_receipt_keys_and_gpus_short(real, monkeypatch):
    import davibemanager.llm.tee as tee_module

    client = TeeClient(
        "https://nano-gpt.com/api/v1",
        "k",
        real["model"],
        client=fixture_server(real),
        intel=lambda raw, s: dcap.verify(raw, s, now=at(real)),
        nvidia=lambda a, n, s: nras.verify(a, n, s, now=real["now"]),
    )
    monkeypatch.setattr(tee_module.secrets, "token_hex", lambda _n: real["nonce"])
    result = client.attest()
    # Sept 2026's capture has no keyset: no receipts, so nothing binds them either; and its quote binds the
    # signing key and our nonce, not its GPUs
    assert result.verified and result.shortfalls == [RECEIPT_KEYS_LOOSE, GPUS_LOOSE]
    assert (result.gpus, result.tcb_status) == (8, "UpToDate")
    assert result.signing_address == real["signing_address"]


def test_the_real_quote_for_another_nonce_is_refused(real):
    """The same genuine quote, replayed against a fresh request."""
    client = TeeClient(
        "https://nano-gpt.com/api/v1",
        "k",
        real["model"],
        client=fixture_server(real),
        intel=lambda raw, s: dcap.verify(raw, s, now=at(real)),
    )
    with pytest.raises(TeeRefused, match="didn't bind"):
        client.attest()  # our nonce is random: the captured quote holds another


def test_a_revoked_tcb_is_refused_whatever_else_is_named(real, monkeypatch):
    """Only the worst status was compared with Revoked, and one this app doesn't list ranks above it: a
    platform Intel had revoked passed as partial beside TDX's TDRelaunchAdvised. (From DA Assistant.)"""
    for platform, module, qe in (("Revoked", "TDRelaunchAdvised", "UpToDate"),
                                 ("UpToDate", "Revoked", "SomethingNew"),
                                 ("SomethingNew", "UpToDate", "Revoked")):
        dcap._cache.clear()
        monkeypatch.setattr(dcap, "platform_level", lambda *a, status=platform: {"tcbStatus": status})
        monkeypatch.setattr(dcap, "module_status", lambda *a, status=module: status)
        monkeypatch.setattr(dcap, "qe_status", lambda *a, status=qe: status)
        with pytest.raises(dcap.DcapError, match="revoked this platform"):
            intel(real)
    monkeypatch.undo()
    dcap._cache.clear()
    monkeypatch.setattr(dcap, "module_status", lambda *a: "TDRelaunchAdvised")
    assert intel(real).status == "TDRelaunchAdvised"           # partial, and named


# --- Intel's chain: only certificate authorities may sign certificates ----------------------

CHAIN_NOW = datetime(2026, 9, 26, tzinfo=UTC)


def _key_usage(cert_sign: bool):
    """keyUsage as Intel's certificates have it: a CA's key signs certificates and CRLs, any other's
    signs data."""
    from cryptography import x509
    return x509.KeyUsage(digital_signature=not cert_sign, content_commitment=not cert_sign,
                         key_encipherment=False, data_encipherment=False, key_agreement=False,
                         key_cert_sign=cert_sign, crl_sign=cert_sign, encipher_only=False, decipher_only=False)


def synthetic_cert(name, key, issuer=None, ca=None, path_length=None, cert_sign=None):
    """A certificate named `name` for `key`, signed by `issuer` ((its certificate, its key)) or by itself;
    with basicConstraints if `ca` is given, and keyUsage if `cert_sign` is."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    issuer_cert, issuer_key = issuer or (None, key)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer_cert.subject if issuer_cert else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(datetime(2018, 1, 1, tzinfo=UTC))
               .not_valid_after(datetime(2049, 1, 1, tzinfo=UTC)))
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    if cert_sign is not None:
        builder = builder.add_extension(_key_usage(cert_sign), critical=True)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def chain_keys():
    """verify_chain held a certificate to its issuer's name, signature and dates, and no more: any
    certificate Intel's root vouched for (the TCB signing one, a PCK certificate whose key a compromised
    platform gave up) could issue certificates of its own that passed as Intel's. Synthetic chains, under
    a root of their own; the real one is checked above. (From DA Assistant's copy, Nov 2026.)"""
    from cryptography.hazmat.primitives.asymmetric import ec
    return {name: ec.generate_private_key(ec.SECP256R1()) for name in ("root", "ca", "leaf")}


def test_a_chain_of_authorities_allowed_to_sign_verifies(chain_keys):
    k = chain_keys
    root = synthetic_cert("Test Root CA", k["root"], ca=True, path_length=1, cert_sign=True)
    ca = synthetic_cert("Test CA", k["ca"], (root, k["root"]), ca=True, path_length=0, cert_sign=True)
    leaf = synthetic_cert("Test leaf", k["leaf"], (ca, k["ca"]), ca=False, cert_sign=False)
    dcap.verify_chain([leaf, ca], root, CHAIN_NOW)


def test_a_chain_through_a_certificate_that_is_no_ca_is_refused(chain_keys):
    k = chain_keys
    root = synthetic_cert("Test Root CA", k["root"], ca=True, path_length=1, cert_sign=True)
    signing = synthetic_cert("Intel SGX TCB Signing", k["ca"], (root, k["root"]), ca=False, cert_sign=False)
    leaf = synthetic_cert("Intel SGX PCK Certificate", k["leaf"], (signing, k["ca"]), ca=False, cert_sign=False)
    with pytest.raises(dcap.DcapError, match="CN=Intel SGX TCB Signing signed a certificate, and is not a "
                                             "certificate authority"):
        dcap.verify_chain([leaf, signing], root, CHAIN_NOW)
    bare = synthetic_cert("Bare", k["ca"], (root, k["root"]))           # nor one that doesn't say what it is
    leaf = synthetic_cert("Test leaf", k["leaf"], (bare, k["ca"]), ca=False)
    with pytest.raises(dcap.DcapError, match="Bare signed a certificate, and is not a certificate authority"):
        dcap.verify_chain([leaf, bare], root, CHAIN_NOW)


def test_an_authority_beyond_its_path_length_is_refused(chain_keys):
    k = chain_keys
    root = synthetic_cert("Test Root CA", k["root"], ca=True, path_length=0, cert_sign=True)
    ca = synthetic_cert("Test CA", k["ca"], (root, k["root"]), ca=True, path_length=0, cert_sign=True)
    leaf = synthetic_cert("Test leaf", k["leaf"], (ca, k["ca"]), ca=False, cert_sign=False)
    with pytest.raises(dcap.DcapError, match="Test Root CA may have 0 certificate authorities below it, and the "
                                             "chain puts 1 there"):
        dcap.verify_chain([leaf, ca], root, CHAIN_NOW)


def test_an_authority_whose_key_is_not_for_certificates_is_refused(chain_keys):
    k = chain_keys
    root = synthetic_cert("Test Root CA", k["root"], ca=True, path_length=1, cert_sign=True)
    ca = synthetic_cert("Test CA", k["ca"], (root, k["root"]), ca=True, path_length=0, cert_sign=False)
    leaf = synthetic_cert("Test leaf", k["leaf"], (ca, k["ca"]), ca=False, cert_sign=False)
    with pytest.raises(dcap.DcapError, match="Test CA signed a certificate with a key not meant for that"):
        dcap.verify_chain([leaf, ca], root, CHAIN_NOW)


# --- clocks that count sleep -----------------------------------------------------------------

@pytest.fixture
def asleep(monkeypatch):
    """The boot clock, which moves on while the computer is suspended, set by the test; the monotonic one,
    which stands still across a suspend, left as it is (it moves milliseconds here). The enclaves'
    attestations, Intel's collateral and NVIDIA's keys were aged by time.monotonic: a laptop that slept for
    hours took them all for as fresh as when it went to sleep."""
    if not hasattr(time, "CLOCK_BOOTTIME"):
        pytest.skip("no CLOCK_BOOTTIME here")
    clock = {"boot": 1000.0}
    real = time.clock_gettime
    monkeypatch.setattr(time, "clock_gettime", lambda which: clock["boot"] if which == time.CLOCK_BOOTTIME
                        else real(which))
    return clock


def test_the_boot_clock_is_read_and_the_monotonic_one_only_without_it(asleep, monkeypatch):
    assert dcap.since_boot() == 1000.0
    monkeypatch.setattr(time, "monotonic", lambda: 50.0)
    monkeypatch.setattr(dcap, "_BOOTTIME", None)
    assert dcap.since_boot() == 50.0
    monkeypatch.setattr(dcap, "_BOOTTIME", time.CLOCK_BOOTTIME)

    def no_clock(which):
        raise OSError("no such clock")
    monkeypatch.setattr(time, "clock_gettime", no_clock)
    assert dcap.since_boot() == 50.0


def test_intels_collateral_is_fetched_again_after_a_sleep(asleep, monkeypatch):
    monkeypatch.setattr(dcap, "_cache", {})
    asked = []
    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: asked.append(r) or httpx.Response(200, content=b"collateral")))
    for _ in range(2):
        assert dcap._fetch(client, dcap.ROOT_CRL_URL)[0] == b"collateral"
    assert len(asked) == 1
    asleep["boot"] += 2 * 3600
    dcap._fetch(client, dcap.ROOT_CRL_URL)
    assert len(asked) == 2


def test_nvidias_keys_are_fetched_again_after_a_sleep(asleep, monkeypatch):
    monkeypatch.setattr(nras, "_keys", {"at": 0.0, "keys": {}})
    asked = []
    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: asked.append(r) or httpx.Response(200, json={"keys": [{"kid": "k1"}]})))
    for _ in range(2):
        assert "k1" in nras._jwks(client)
    assert len(asked) == 1
    asleep["boot"] += 2 * 3600
    nras._jwks(client)
    assert len(asked) == 2


async def test_a_tee_attestation_is_made_again_after_a_sleep(asleep):
    from davibemanager.config import Config, Provider
    from davibemanager.llm.tee import Attestation
    from davibemanager.models import TEE_REATTEST_SECONDS, Models
    cfg = Config(providers=[Provider("NanoGPT", "https://nano-gpt.com/api/v1")])
    m = Models(cfg, save_config=lambda c: None, emit=lambda *a, **k: None, log=lambda *a, **k: None)
    made = []

    class Enclave:
        def attest(self):
            made.append(1)
            return Attestation(verified=True, level="full", nonce_ok=True)

        def close(self):
            pass
    m.tee_factory = lambda base, key, model: Enclave()
    m.key = lambda prov: "k"
    for _ in range(2):
        await m.tee_guard(cfg.providers[0], "TEE/glm-5.3")
    assert len(made) == 1
    asleep["boot"] += TEE_REATTEST_SECONDS + 1                 # a quarter of an hour asleep
    await m.tee_guard(cfg.providers[0], "TEE/glm-5.3")
    assert len(made) == 2


async def test_the_private_enclave_is_attested_again_after_a_sleep(asleep):
    from davibemanager.llm.private_mode import Enclave
    verified = []
    from types import SimpleNamespace
    enclave = Enclave("https://nano-gpt.com/api/v1/private/tinfoil",          # one with no deadline of its own
                      verifier=lambda relay, secret: verified.append(1) or SimpleNamespace(expires_at=None))
    await enclave.current()
    await enclave.current()
    assert len(verified) == 1
    asleep["boot"] += 2 * 3600
    await enclave.current()
    assert len(verified) == 2


def test_tee_models_are_named_so():
    assert is_tee("TEE/glm-5.3-flash")
    assert not is_tee("Steelskull/teething")


def test_a_tee_or_private_model_is_one_however_its_written():
    """However the id is written ("Tee/…", "Private/…", a space before it): when in doubt, attested or sealed (DA
    Toolkit's llm/tee.py)."""
    from davibemanager.llm.tee import is_private_mode

    for model in ("tee/glm-5.3-flash", " TEE/glm-5.3", "Tee/kimi-k3", "private/glm-5-3", "Private/glm-5-3",
                  " private/glm-5-3", "PRIVATE/kimi-k3-1-pro"):
        assert is_tee(model), model
    for model in ("private/glm-5-3", "Private/glm-5-3", " private/kimi", "PRIVATE/x"):
        assert is_private_mode(model), model
    for model in ("Steelskull/teething", "glm-5.3", "", None, "x/private/y"):
        assert not is_tee(model) and not is_private_mode(model), model
    assert not is_private_mode("TEE/glm-5.3")


# --- per-instance providers (Chutes), relays and outages ---------------------------------


class InstanceEvidence:
    """Chutes' per-instance attestation, built with real keys: each instance's
    certificate key is bound into its quote's report data, and signs a body
    carrying the nonce, the quote and the GPU evidence (TEE/kimi-k3's shape)."""

    def __init__(self, count: int = 2) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa

        self.keys, self.certs = [], []
        for i in range(count):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "attestation")])
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(i + 1)
                .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
                .not_valid_after(datetime(2027, 1, 1, tzinfo=UTC))
                .sign(key, hashes.SHA256())
            )
            self.keys.append(key)
            self.certs.append(cert)
        self.gpu_nonce = "ab" * 32

    def body(
        self,
        nonce: str,
        *,
        sign_with=None,
        bind: bool = True,
        signed_nonce: str | None = None,
        other_quote: bool = False,
        failed: tuple = (),
        quote_key: str = "tdx_quote",
    ) -> dict:
        import hashlib

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        evidence = []
        for i, (key, cert) in enumerate(zip(self.keys, self.certs, strict=True)):
            spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            bound = hashlib.sha256(spki).digest() if bind else bytes(32)
            quote = bytes.fromhex(fake_quote(bytes.fromhex(self.gpu_nonce) + bound))
            signed_quote = bytes.fromhex(fake_quote(bytes(64))) if other_quote else quote
            gpu = [{"arch": "HOPPER", "evidence": "e", "certificate": "c"}]
            attested = json.dumps(
                {
                    "nonce": signed_nonce or nonce,
                    "evidence": {
                        quote_key: base64.b64encode(signed_quote).decode(),
                        "nvtrust_evidence": json.dumps(gpu),
                    },
                }
            ).encode()
            signature = (sign_with or key).sign(attested, padding.PKCS1v15(), hashes.SHA256())
            evidence.append(
                {
                    "instance_id": f"inst-{i}",
                    "quote": base64.b64encode(quote).decode(),
                    "certificate": base64.b64encode(cert.public_bytes(Encoding.DER)).decode(),
                    "signature": base64.b64encode(signature).decode(),
                    "attested_body": base64.b64encode(attested).decode(),
                }
            )
        return {"evidence": evidence, "failed_instance_ids": list(failed)}


def shaped(respond, *, model: str = "TEE/kimi-k3", seen: dict | None = None) -> TeeClient:
    """A TeeClient whose /tee/attestation answers `respond(nonce) -> (status, body)`."""
    seen = seen if seen is not None else {}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith(NRAS_URL):
            seen.setdefault("nras_nonces", []).append(json.loads(request.content)["nonce"])
            return httpx.Response(200, json=[["JWT", jwt({"x-nvidia-overall-att-result": True})]])
        if "/tee/attestation" in url and request.url.params.get("report") == "aci":
            # as nano-gpt answers for a model it has no gateway report of (a 200 that can't be read is
            # another matter: GATEWAY_UNCHECKED)
            return httpx.Response(400, json={"error": "report=aci is only available for models served through RedPill"})
        if "/tee/attestation" in url:
            status, body = respond(request.url.params["nonce"])
            return httpx.Response(status, json=body)
        if "/tee/signature/" in url:
            return httpx.Response(400, json={"error": "TEE signature is not available"})
        return httpx.Response(404)

    def nvidia_verify(answer, nonce, session):
        seen.setdefault("verified_nonces", []).append(nonce)
        return 8

    return TeeClient(
        "https://nano-gpt.com/api/v1",
        "k",
        model,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        intel=lambda raw, session: UP_TO_DATE,
        nvidia=nvidia_verify,
    )


@pytest.fixture(scope="module")
def instances() -> InstanceEvidence:
    return InstanceEvidence()


def test_every_instance_bound_and_signed_is_fully_attested(instances):
    seen: dict = {}
    client = shaped(lambda nonce: (200, instances.body(nonce)), seen=seen)
    result = client.attest()
    # Each instance's quote binds its GPU evidence's nonce: its GPUs are its own.
    assert result.level == "full" and result.instances == 2 and result.gpus == 16
    assert "signs no replies" in result.detail
    assert result.attested == "instances"
    assert "each of the 2 instances" in what_was_attested(result)
    assert "nothing shows which machine answered" in what_was_attested(result)
    # NVIDIA's verdict is sought for the nonce each quote binds, as measured live.
    assert seen["nras_nonces"] == seen["verified_nonces"] == [instances.gpu_nonce] * 2
    with pytest.raises(ProviderError, match="signs no replies"):
        client.verify_reply("chatcmpl-1")


@pytest.mark.parametrize(
    "shape, refusal",
    [
        ({"signed_nonce": "00" * 32}, "didn't sign our nonce"),
        ({"bind": False}, "quote doesn't bind"),
        ({"other_quote": True}, "signed a different quote"),
        ({"failed": ("inst-9",)}, "1 of 3 .* couldn't be attested"),
    ],
)
def test_an_instance_that_doesnt_hold_refuses_them_all(instances, shape, refusal):
    with pytest.raises(TeeRefused, match=refusal):
        shaped(lambda nonce: (200, instances.body(nonce, **shape))).attest()


def test_the_signed_quote_is_read_under_its_name_now_and_before(instances):
    """Chutes renamed the signed copy of the quote tdx_quote -> quote (Nov 2026): either is read, and
    either must be exactly the quote the instance presented."""
    assert shaped(lambda nonce: (200, instances.body(nonce, quote_key="quote"))).attest().level == "full"
    with pytest.raises(TeeRefused, match="signed a different quote"):
        shaped(lambda nonce: (200, instances.body(nonce, quote_key="quote", other_quote=True))).attest()
    with pytest.raises(TeeRefused, match="signed a different quote"):
        shaped(lambda nonce: (200, instances.body(nonce, quote_key="neither"))).attest()


def test_an_instance_signed_by_another_key_is_refused(instances):
    other = InstanceEvidence(1).keys[0]
    with pytest.raises(TeeRefused, match="didn't sign its evidence"):
        shaped(lambda nonce: (200, instances.body(nonce, sign_with=other))).attest()


def test_an_attestation_relayed_for_the_relays_own_nonce_is_refused():
    body = {
        "attestation_type": "chutes",
        "nonce": "f9" * 32,
        "all_attestations": [{"intel_quote": "", "gpu_evidence": []}],
    }
    with pytest.raises(TeeRefused, match=r"relayed by its provider \(chutes\).*nonce the relay"):
        shaped(lambda nonce: (200, body), model="TEE/glm-5.1").attest()


def test_nano_gpts_reason_is_given_and_tinfoil_models_point_to_their_twin():
    reason = "Fresh nonce-bound attestation is not available for Tinfoil via this endpoint."
    with pytest.raises(TeeRefused) as caught:
        shaped(lambda nonce: (400, {"error": reason}), model="TEE/gemma4-31b").attest()
    assert reason in str(caught.value) and "private/ version" in str(caught.value)


def test_a_provider_outage_says_so():
    with pytest.raises(TeeRefused, match="Unable to reach RedPill.*provider's side.*again"):
        shaped(
            lambda nonce: (502, {"error": "Unable to reach RedPill attestation service"})
        ).attest()


def test_an_unknown_shape_names_what_it_held():
    with pytest.raises(TeeRefused, match="doesn't recognise .*holds novel"):
        shaped(lambda nonce: (200, {"novel": 1})).attest()


def test_intels_collateral_that_arrived_but_cant_be_read_refuses(real):
    """An outage is "partial"; an answer that doesn't parse is not an outage."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>not a CRL</html>")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(dcap.DcapError, match="could not be read"):
        dcap.verify(bytes.fromhex(real["intel_quote"]), client, now=at(real))


def test_intels_tcb_ratings_count_only_signed_by_its_own_tcb_signing_certificate():
    """Not by any certificate under Intel's root: a platform's PCK certificate (whose key an out-of-date
    platform can give up) would otherwise rate its own platform's TCB."""
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    from davibemanager.llm import dcap
    now = datetime.now(UTC)

    def cert(name, key, issuer, issuer_key, ca):
        named = lambda n: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, n)])  # noqa: E731
        return (x509.CertificateBuilder().subject_name(named(name)).issuer_name(named(issuer))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .sign(issuer_key, hashes.SHA256()))
    root_key, ca_key, pck_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = cert("Intel SGX Root CA", root_key, "Intel SGX Root CA", root_key, True)
    ca = cert("Intel SGX PCK Platform CA", ca_key, "Intel SGX Root CA", root_key, True)
    pck = cert("Intel SGX PCK Certificate", pck_key, "Intel SGX PCK Platform CA", ca_key, False)
    raw = '{"id":"TDX","version":3,"tcbLevels":[{"tcbStatus":"UpToDate"}]}'
    r, s = decode_dss_signature(pck_key.sign(raw.encode(), ec.ECDSA(hashes.SHA256())))
    content = ('{"tcbInfo":' + raw + ',"signature":"' + (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex() + '"}').encode()
    chain = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (pck, ca, root)).decode()
    with pytest.raises(dcap.DcapError, match="TCB signing certificate"):
        dcap._signed_json(content, "tcbInfo", chain, root, now)


def test_without_nvidias_keys_all_but_its_signature_is_still_checked(real, monkeypatch):
    """NVIDIA's keys can't be fetched: its verdict counts as unchecked (a partial attestation), but evidence
    made for another nonce (replayed) or out of date is refused all the same; and keys fetched before,
    though more than an hour ago, are still NVIDIA's: used when no fresh ones can be had."""
    monkeypatch.setitem(nras._keys, "keys", {})
    with pytest.raises(nras.KeysUnavailable):
        nvidia(real, jwks={"no": "keys"})
    with pytest.raises(nras.NrasError, match="nonce"):
        nvidia(real, jwks={"no": "keys"}, nonce="00" * 32)
    with pytest.raises(nras.NrasError, match="validity window"):
        nvidia(real, jwks={"no": "keys"}, now=real["now"] + 86400)
    assert nvidia(real) == 8                              # fetched now: kept
    monkeypatch.setitem(nras._keys, "at", 0.0)            # long ago
    assert nvidia(real, jwks={"no": "keys"}) == 8


def test_the_quoting_enclave_must_be_intels_whether_or_not_intels_collateral_can_be_had(real, monkeypatch):
    """It's what makes the attestation key the QE's, not any enclave's the platform certified: checked
    against Intel's TD_QE identity even when Intel's collateral is out of reach (or made so)."""
    quote = dcap.parse_quote(bytes.fromhex(real["intel_quote"]))
    dcap.qe_is_intels(dcap.INTEL_TD_QE, quote.qe_report)                  # the real one is Intel's
    other = bytearray(quote.qe_report)
    other[128:160] = b"\x11" * 32                                          # signed by another key
    with pytest.raises(dcap.DcapError, match="not signed by Intel"):
        dcap.qe_is_intels(dcap.INTEL_TD_QE, bytes(other))
    checked = []
    real_check = dcap.qe_is_intels
    monkeypatch.setattr(dcap, "qe_is_intels", lambda identity, report: checked.append(identity) or real_check(identity, report))
    monkeypatch.setattr(dcap, "_cache", {})
    result = intel(real, intel_status=503)
    assert not result.collateral and checked == [dcap.INTEL_TD_QE]


def _real_client(real, monkeypatch, **server):
    import davibemanager.llm.tee as tee_module
    monkeypatch.setattr(tee_module.secrets, "token_hex", lambda _n: real["nonce"])
    return TeeClient("https://nano-gpt.com/api/v1", "k", real["model"], client=fixture_server(real, **server),
                     intel=lambda raw, s: dcap.verify(raw, s, now=at(real)),
                     nvidia=lambda a, n, s: nras.verify(a, n, s, now=real["now"]))


def test_with_nvidias_keys_out_of_reach_a_verdict_that_says_no_is_refused(real, monkeypatch):
    """The whole real attestation, NVIDIA's keys out of reach: partial, the signature named; a verdict
    that says no is refused all the same, by nras.verify itself (DA Toolkit's test, Nov 2026)."""
    monkeypatch.setitem(nras._keys, "keys", {})
    result = _real_client(real, monkeypatch, jwks={"no": "keys"}).attest()
    assert result.level == "partial" and "NVIDIA signature unchecked" in result.shortfalls
    nras._keys.update(at=0.0, keys={})
    label, overall = real["nras_answer"][0]
    part = overall.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    claims["x-nvidia-overall-att-result"] = False
    header, _, signature = overall.split(".")
    said_no = f"{header}.{base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')}.{signature}"
    rejected = {**real, "nras_answer": [[label, said_no], real["nras_answer"][1]]}
    with pytest.raises(TeeRefused, match="GPU attestation failed: NVIDIA rejected the GPU evidence"):
        _real_client(rejected, monkeypatch, jwks={"no": "keys"}).attest()


REDPILL = {"api_version": "aci/1", "service_capabilities": {"serving": "aggregator"},
           "attestation": {"workload_keyset": {"not_after": 4102444800}}}      # (2100)


def test_redpills_gateway_is_attested_only_in_part_and_its_expired_keys_are_refused(real, monkeypatch):
    """RedPill's gateway passes each request on to the model's host: its quote and the GPUs' evidence hold,
    but not that the model itself runs in an enclave, so it isn't called "full"."""
    result = _real_client(real, monkeypatch, extra=REDPILL).attest()
    assert result.level == "partial" and result.shortfalls == [
        RECEIPT_KEYS_LOOSE, "the model's own enclave unchecked (RedPill's gateway)", GPUS_LOOSE]
    # the relay's report says it is RedPill's (aci/1, an aggregator): what is attested is the gateway, said so
    # wherever it is shown (DA Toolkit's copy of llm/tee.py, the one copy since Nov 2026; SealedLore 9af15c1)
    assert result.attested == "gateway" and result.headline == "TEE gateway attested"
    assert result.gpus == 8 and result.tcb_status == "UpToDate"
    expired = {**REDPILL, "attestation": {"workload_keyset": {"not_after": 1_700_000_000}}}
    with pytest.raises(TeeRefused, match="attested keys expired"):
        _real_client(real, monkeypatch, extra=expired).attest()


async def test_a_tee_model_attested_in_part_is_said_once(real, monkeypatch):
    from davibemanager.config import Config, Provider
    from davibemanager.models import Models
    told = []
    cfg = Config(providers=[Provider("NanoGPT", "https://nano-gpt.com/api/v1", builder_url="https://nano-gpt.com/api/v1")])
    m = Models(cfg, save_config=lambda c: None, emit=lambda t, **d: told.append(d.get("text", "")), log=lambda e, **d: None)
    m.tee_factory = lambda base, key, model: _real_client(real, monkeypatch, extra=REDPILL)
    m.key = lambda prov: "k"
    for _ in range(2):
        m._tee.clear()
        assert (await m.tee_guard(cfg.providers[0], real["model"]))["level"] == "partial"
    assert len(told) == 1 and told[0].startswith(f"{real['model']}: TEE gateway attested, only in part (")
    assert "Attested: RedPill's TEE gateway" in told[0] and "a private/ model" in told[0]


# --- receipts: a reply's exact bytes and its upstream (Nov 2026; SealedLore's tests) ---------------

STREAM = (
    b'data: {"id": "req_9", "choices": [{"delta": {"content": "ok"}}]}\n\n'
    b'data: {"id": "req_9", "choices": [{"delta": {}, "finish_reason": "stop"}]}\n\n'
    b"data: [DONE]\n\n"
)
# When the gateway served the reply (its receipt's `served_at`), when the request was sent, and the time the check is
# made, by the client's clock (SealedLore's 1a61096).
SERVED = 1_800_000_000
SENT = SERVED - 2.0
CHECKED = SERVED + 3.0


def _public(private_key: int) -> str:
    """KEY's uncompressed public key, as RedPill's keyset lists the e2ee key whose address is the
    attested signing address."""
    from davibemanager.llm import ethsig

    point = ethsig._mul(private_key, ethsig._G)
    return "04" + point[0].to_bytes(32, "big").hex() + point[1].to_bytes(32, "big").hex()


def receipt_server(
    *,
    stream: bytes = STREAM,
    body_hash: str | None = None,
    upstream: str = "verified",
    receipt_key=None,
    tied: str = "e2ee",
    digest: str | None = None,
    not_ready: int = 0,
    seen: list | None = None,
    not_after: int = 4_000_000_000,
    signer: int = KEY,
    aci: str = "none",
    plain=None,
    also: int | None = None,
    with_receipt: bool = True,
    session: dict | None = None,
    session_body: bytes | None = None,
    session_status: int = 200,
    session_headers: dict | None = None,
    guarded: bool = False,
    served_at: int | None = SERVED,
    signature_error: tuple[int, str] | None = None,
):
    """nano-gpt as live (Nov 4 2026): the attestation's quote binds the signing key; the keyset beside
    it lists that key as its e2ee key ("e2ee"), or the quote binds the keyset itself ("statement"), or
    neither ("none"); the signature lookup returns the record the signing key signed and RedPill's
    receipt, signed by the keyset's Ed25519 key, for `stream`'s bytes.

    `aci` is what `report=aci` answers (Nov 10 2026): RedPill's report binding the keyset to our nonce
    ("bound"), to another ("unbound"), a 400 ("400"), or the plain report as before nano-gpt offered it
    ("none"). `plain(nonce) -> (status, body)` stands in for the plain report. With `also`, the keyset
    lists a second e2ee key, that one's. `with_receipt` False: the record comes with no receipt in it.

    `session`: RedPill's record of the gateway's session, which the receipt names by its sha256 and
    api.redpill.ai serves (as `session_body`, or with `session_status` / `session_headers`, when given).
    `guarded`: the client is built as the app builds the TEE client's (llm/secure_http.make_client: its
    redirect guard), not a bare one.

    `served_at`: when the receipt says the gateway served the reply; None, the moment the record is looked up (for a
    request the app's own client sends, dated by this computer's clock). `signature_error`: (status, message) the
    signature lookup answers instead."""
    import hashlib

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from davibemanager.llm import tee

    gateway = Ed25519PrivateKey.generate()
    receipt_signer = receipt_key or gateway
    public = gateway.public_key().public_bytes_raw().hex()
    keyset = {
        "subject": None,
        "not_after": not_after,
        "receipt_signing_keys": [
            {"key_id": "dstack-kms-receipt-ed25519-v1", "algo": "ed25519", "public_key": public}
        ],
        "e2ee_public_keys": [
            {
                "key_id": "dstack-kms-e2ee-v1",
                "algo": "secp256k1-aes-256-gcm-hkdf-sha256",
                "public_key": _public(KEY if tied != "none" else 7),
            }
        ] + ([{"key_id": "dstack-kms-e2ee-v2", "algo": "secp256k1-aes-256-gcm-hkdf-sha256",
               "public_key": _public(also)}] if also is not None else []),
        "tls_public_keys": [],
    }
    keyset_digest = tee._digest(tee._canonical(keyset))
    address = address_of(KEY).lower()
    request_hash = hashlib.sha256(b"the request forwarded").hexdigest()
    response_hash = (body_hash or "sha256:" + hashlib.sha256(stream).hexdigest())[7:]
    pending = [not_ready]
    session_id = hashlib.sha256(tee._canonical(session)).hexdigest() if session else "s"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if seen is not None:
            seen.append(request)
        if url.startswith(NRAS_URL):
            return httpx.Response(200, json=[["JWT", jwt({"x-nvidia-overall-att-result": True})], {}])
        if url.startswith(tee.SESSION_RECORDS):
            body = session_body if session_body is not None else json.dumps(session).encode()
            # pieces, as a stream with no length named
            content = iter(body) if isinstance(body, list) else body
            return httpx.Response(session_status, content=content, headers=session_headers or {})
        if "/tee/attestation" in url:
            nonce = request.url.params["nonce"]
            if request.url.params.get("report") == "aci" and aci != "none":
                if aci == "400":
                    return httpx.Response(
                        400, json={"error": "report=aci is only available for models served through RedPill"})
                if aci == "429":
                    return httpx.Response(429, json={"error": "Rate limit exceeded"})
                if aci == "shapeless":
                    return httpx.Response(200, json={"api_version": "aci/1", "attestation": "soon"})
                bound_to = nonce if aci == "bound" else "ab" * 32
                statement = (
                    f'{{"keyset_digest":"{keyset_digest}","nonce":"{bound_to}",'
                    '"purpose":"aci.report_data.v1"}'
                ).encode()
                report = hashlib.sha256(statement).digest() + bytes(32)
                return httpx.Response(
                    200,
                    json={
                        "api_version": "aci/1",
                        "workload_keyset_digest": keyset_digest,
                        "attestation": {
                            "tee_type": "tdx",
                            "workload_keyset": keyset,
                            "report_data": report[:32].hex(),
                            "evidence": {"quote": fake_quote(report)},
                        },
                    },
                )
            if plain is not None:
                status, body = plain(nonce)
                return httpx.Response(status, json=body)
            if tied == "statement":
                statement = (
                    f'{{"keyset_digest":"{keyset_digest}","nonce":"{nonce}",'
                    '"purpose":"aci.report_data.v1"}'
                ).encode()
                report = hashlib.sha256(statement).digest() + bytes(32)
            else:
                report = bytes.fromhex(address[2:]) + bytes(12) + bytes.fromhex(nonce)
            return httpx.Response(
                200,
                json={
                    "signing_address": address,
                    "intel_quote": fake_quote(report),
                    "nvidia_payload": json.dumps({"evidence_list": [{"evidence": "e"}]}),
                    "attestation": {"report_data": report[:32].hex(), "workload_keyset": keyset},
                },
            )
        if "/tee/signature/" in url:
            if signature_error is not None:
                status, message = signature_error
                return httpx.Response(status, json={"error": message})
            if pending[0]:
                pending[0] -= 1
                return httpx.Response(404, json={"error": "not yet"})
            text = f"{request_hash}:{response_hash}"
            receipt = {
                "api_version": "aci/1",
                "receipt_id": "rcpt-1",
                "key_id": "dstack-kms-receipt-ed25519-v1",
                "served_at": int(time.time()) if served_at is None else served_at,
                "workload_keyset_digest": digest or keyset_digest,
                "event_log": [
                    {"type": "request.received", "body_hash": f"sha256:{request_hash}"},
                    {"type": "upstream.verified", "result": upstream, "required": True,
                     "session_id": session_id, "model_id": "m"},
                    {"type": "response.returned", "body_hash": f"sha256:{response_hash}"},
                ],
            }
            receipt["signature"] = receipt_signer.sign(tee._canonical(receipt)).hex()
            return httpx.Response(
                200,
                json={
                    "text": text,
                    "signature": sign(personal_hash(text.encode()), signer, 4242).hex(),
                    "signing_address": address,
                    "signing_algo": "ecdsa",
                    **({"receipt": receipt} if with_receipt else {}),
                },
            )
        return httpx.Response(404)

    if guarded:
        from davibemanager.llm.secure_http import make_client

        return make_client("https://nano-gpt.com/api/v1", transport=httpx.MockTransport(handler), trust_env=False)
    return httpx.Client(transport=httpx.MockTransport(handler))


def receipt_client(model: str = "TEE/glm-5.3-flash", **server) -> TeeClient:
    client = TeeClient(
        "https://nano-gpt.com/api/v1",
        "k",
        model,
        client=receipt_server(**server),
        intel=lambda raw, session: UP_TO_DATE,
        nvidia=lambda answer, nonce, session: 8,
        wall=lambda: CHECKED,
    )
    client.attest()
    return client


def streamed(stream: bytes = STREAM) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(stream).hexdigest()


def attested(seen: list) -> list:
    """The model's own attestations asked for, not the gateway's report asked for beside each."""
    return [r for r in seen if "/tee/attestation" in str(r.url) and r.url.params.get("report") != "aci"]


def test_a_streamed_reply_is_checked_to_its_exact_bytes_and_its_receipt():
    client = receipt_client()
    assert client.keyset is not None, "the keyset holds the attested key"
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) == "verified"


def test_bytes_other_than_those_signed_fail():
    client = receipt_client()
    assert client.check_reply("req_9", sent_at=SENT, body_hash=streamed(b"data: [DONE]\n\n")) == "failed"


def test_a_record_signed_by_another_key_fails():
    assert receipt_client(signer=1).check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "failed"


def test_a_model_whose_streams_nano_gpt_rebuilds_is_checked_by_signature_alone():
    client = receipt_client(model="TEE/gemma-4-31b-it")
    assert client.check_reply("req_9", sent_at=SENT, body_hash=streamed(b"rebuilt")) == "signed"


def test_a_receipt_whose_upstream_wasnt_verified_fails():
    assert receipt_client(upstream="failed").check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "failed"


def test_a_receipt_signed_by_another_key_fails():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    client = receipt_client(receipt_key=Ed25519PrivateKey.generate())
    assert client.check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "failed"


def test_a_receipt_under_keys_renewed_since_is_unchecked_not_failed():
    client = receipt_client(digest="sha256:" + "0" * 64)
    with pytest.raises(ProviderError, match="keys changed"):
        client.check_reply("req_9", sent_at=SENT, body_hash=streamed())


def test_a_keyset_the_quote_binds_itself_is_taken_and_one_tied_neither_way_is_not():
    bound = receipt_client(tied="statement")
    assert bound.keyset is not None
    result = bound.attest()
    # RedPill's own form binds the receipt keys; what it binds is the gateway's, the model's host its word
    assert result.shortfalls == [OWN_ENCLAVE_UNCHECKED, GPUS_LOOSE], "RedPill's own form binds the receipt keys"
    assert result.attested == "gateway", "the keyset is the gateway's"
    loose = receipt_client(tied="none")
    assert loose.keyset is None


def test_a_stream_just_ended_waits_for_its_receipt(monkeypatch):
    from davibemanager.llm import tee

    monkeypatch.setattr(tee, "RECEIPT_RETRY_SECONDS", 0)
    seen: list = []
    client = receipt_client(not_ready=2, seen=seen)
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), route="r1") == "verified"
    lookups = [r for r in seen if "/tee/signature/" in str(r.url)]
    assert len(lookups) == 3 and "rcpt-1" in str(lookups[-1].url)
    assert all(r.headers.get("X-TEE-Verification-Route") == "r1" for r in lookups)


def test_a_reply_that_named_no_receipt_is_looked_up_once(monkeypatch):
    from davibemanager.llm import tee

    monkeypatch.setattr(tee, "RECEIPT_RETRY_SECONDS", 0)
    seen: list = []
    client = receipt_client(not_ready=1, seen=seen)
    with pytest.raises(ProviderError, match="no signature for this reply"):
        client.check_reply("req_9", sent_at=SENT, body_hash=streamed())
    assert len([r for r in seen if "/tee/signature/" in str(r.url)]) == 1


def test_a_receipt_served_before_the_request_was_sent_fails():
    """Only the response hash tied a receipt to the stream, and served_at was held to the keys' expiry alone: a relay
    could hand back an earlier signed stream with its receipt, and it read "verified" (SealedLore's 1a61096)."""
    from davibemanager.llm.tee import RECEIPT_CLOCK_SKEW_SECONDS as SKEW

    def mark(served_at: int) -> str:
        client = receipt_client(served_at=served_at)
        return client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed())

    assert mark(SERVED) == "verified"
    assert mark(int(SENT - SKEW)) == "verified", "this computer's clock a little ahead"
    assert mark(int(CHECKED + SKEW)) == "verified", "or a little behind"
    assert mark(int(SENT) - 3600) == "failed", "an hour-old exchange handed back"
    assert mark(int(SENT - SKEW) - 1) == "failed"
    assert mark(int(CHECKED + SKEW) + 1) == "failed", "served after it was checked"


def test_a_receipt_with_no_time_its_request_was_sent_is_unchecked():
    client = receipt_client()
    with pytest.raises(ProviderError, match="request was sent isn't known"):
        client.check_reply("req_9", receipt_id="rcpt-1", body_hash=streamed())


async def test_a_stream_is_dated_by_when_its_request_went_and_its_receipt_held_to_it(tmp_path):
    """The client the gateway and the app's own requests use dates each request as it goes, and the reply's check
    holds its receipt to that: an exchange the attested gateway served an hour before is another request's, handed
    back, and the model is attested again before anything more goes to it."""
    from davibemanager.llm.client import LLMClient

    http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(
        200, content=STREAM, headers={"content-type": "text/event-stream", "X-Receipt-Id": "rcpt-1"})))
    before = time.time()
    events = [e async for e in LLMClient("https://nano-gpt.com/api/v1", "k", http).stream(
        "TEE/glm-5.3-flash", [{"role": "user", "content": "hi"}], exact=True)]
    done = events[-1][1]
    assert done.sent_at is not None and before <= done.sent_at <= time.time()

    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged, served_at=int(time.time()) - 3600)
    factory, asked = _stream_of(STREAM)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory, times=2)
    assert all('"ok"' in text for text in said)                    # nothing held back or changed
    assert [e["tee"] for e in log if e["kind"] == "tee_reply"] == ["failed", "failed"]
    errors = [d["text"] for kind, d in told if kind == "toast" and d.get("level") == "error"]
    assert len(errors) == 1 and "attested again" in errors[0]
    assert len(attested(seen)) == 2
    # served as the request went: verified
    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory)
    assert [e["tee"] for e in log if e["kind"] == "tee_reply"] == ["verified"]


def test_a_receipt_lookup_waits_on_its_status_not_its_words(monkeypatch):
    """A lookup was tried again for twenty seconds whenever its error's words held "404": a 500 whose message named
    one, say (SealedLore's 1a61096)."""
    from davibemanager.llm import tee

    monkeypatch.setattr(tee, "RECEIPT_RETRY_SECONDS", 0)
    monkeypatch.setattr(tee, "RECEIPT_WAIT_SECONDS", 0.3)
    seen: list = []
    client = receipt_client(seen=seen, signature_error=(500, "the upstream answered 404"))
    with pytest.raises(ProviderError, match="no signature for this reply"):
        client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed())
    assert len([r for r in seen if "/tee/signature/" in str(r.url)]) == 1
    # a 404 is waited for, by its status
    seen = []
    client = receipt_client(seen=seen, not_ready=1)
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) == "verified"
    assert len([r for r in seen if "/tee/signature/" in str(r.url)]) == 2


def test_a_reply_whose_bytes_cant_be_compared_is_signed_not_verified():
    client = receipt_client()
    assert client.check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "verified"
    for model in ("TEE/gemma-4-31b-it", "tee/Gemma-4-31b-it"):          # however it is written
        rebuilt = receipt_client(model=model)
        assert rebuilt.check_reply("req_9", sent_at=SENT, body_hash=streamed(b"rebuilt")) == "signed"
        assert rebuilt.verify_reply("req_9", sent_at=SENT, body_hash=streamed(b"rebuilt")) is True
    assert receipt_client(upstream="failed").verify_reply("req_9", sent_at=SENT, body_hash=streamed()) is False


# A reply as RedPill's gateway signs it, what it charged at the end of its `usage`, and as nano-gpt
# passes it on since Dec 2026: that taken out.
SIGNED_STREAM = STREAM.replace(
    b"data: [DONE]", b'data: {"id":"req_9","choices":[],"usage":{"prompt_tokens":19,"completion_tokens":38,'
    b'"total_tokens":57,"cost":0.0001938}}\n\ndata: [DONE]')
PRICE_TAKEN_OUT = SIGNED_STREAM.replace(b',"cost":0.0001938', b"")


def came(stream: bytes) -> dict:
    """What a client keeps of a reply whose bytes were `stream`."""
    from davibemanager.llm.tee_price import Carried

    kept = Carried()
    kept.update(stream)
    return {"sent_at": SENT, "body_hash": "sha256:" + kept.hexdigest(), "carried": kept}


def test_a_reply_whose_price_nano_gpt_took_out_is_verified_with_it_put_back():
    """All it changes in a reply RedPill serves (DA Assistant, live, Dec 26 2026). Every honest one read
    "check failed", and had its model attested again."""
    client = receipt_client(stream=SIGNED_STREAM)
    for altered in (True, False):                   # the hash is proof, whatever nano-gpt says of it
        mark = client.check_reply("req_9", receipt_id="rcpt-1", altered=altered, **came(PRICE_TAKEN_OUT))
        assert (mark, mark.receipt) == ("verified", True)
    assert client.verify_reply("req_9", altered=True, **came(PRICE_TAKEN_OUT)) is True
    # signed by another key, or with a receipt that doesn't hold, it is no better for it
    for broken in ({"signer": KEY + 1}, {"upstream": "failed"}):
        other = receipt_client(stream=SIGNED_STREAM, **broken)
        assert other.check_reply("req_9", altered=True, **came(PRICE_TAKEN_OUT)) == "failed"


def test_a_reply_changed_in_any_other_way_fails_whatever_nano_gpt_says(monkeypatch):
    from davibemanager.llm import tee_price

    monkeypatch.setattr(tee_price, "SEARCH_SECONDS", 60)         # every price is tried, however slow the machine
    client = receipt_client(stream=SIGNED_STREAM)
    for changed in (PRICE_TAKEN_OUT.replace(b'"ok"', b'"no"'), PRICE_TAKEN_OUT + b"\n",
                    PRICE_TAKEN_OUT.replace(b'"total_tokens":57', b'"total_tokens":58')):
        assert changed != PRICE_TAKEN_OUT
        for altered in (True, False):
            assert client.check_reply("req_9", altered=altered, **came(changed)) == "failed"


def test_a_reply_that_cant_be_told_from_a_changed_one_is_unchecked_never_signed():
    """nano-gpt could have any change read "signed, text not compared", by owning up to one and making
    the prices take too long, or by ending the reply early (SealedLore's review, Dec 29 2026)."""
    from davibemanager.llm.tee_price import AFTER_USAGE_MOST_BYTES

    client = receipt_client(stream=SIGNED_STREAM)
    endless = came(PRICE_TAKEN_OUT.replace(b'"ok"', b'"no"') + b": " + b"x" * AFTER_USAGE_MOST_BYTES)
    with pytest.raises(ProviderError, match="couldn't be told"):
        client.check_reply("req_9", altered=True, **endless)
    with pytest.raises(ProviderError, match="couldn't be told"):
        client.check_reply("req_9", altered=True, sent_at=SENT, body_hash=streamed(b"other"))
    with pytest.raises(ProviderError, match="didn't arrive whole"):
        client.check_reply("req_9", altered=True, sent_at=SENT)
    # not owned up to, it is a changed reply
    assert client.check_reply("req_9", **endless) == "failed"
    # and a receipt that doesn't hold fails either, all the same
    other = receipt_client(stream=SIGNED_STREAM, upstream="failed")
    assert other.check_reply("req_9", altered=True, **endless) == "failed"
    assert other.check_reply("req_9", sent_at=SENT) == "failed"


def test_the_receipt_keys_are_named_short_whether_a_keyset_comes_or_not():
    """Leaving the keyset out must never read better than sending it loose."""
    with_keys = receipt_client()
    assert with_keys.keyset is not None
    assert RECEIPT_KEYS_LOOSE in with_keys.attest().shortfalls
    without = receipt_client(tied="none")
    assert without.keyset is None
    assert RECEIPT_KEYS_LOOSE in without.attest().shortfalls


def test_expired_receipt_keys_are_refused():
    """SealedLore names them short ("receipt keys expired"); here, as for RedPill's gateway before,
    keys the attestation says have expired are refused."""
    with pytest.raises(TeeRefused, match="attested keys expired"):
        receipt_client(tied="statement", not_after=1)


# --- the gateway's own report (report=aci, nano-gpt, Nov 10 2026; SealedLore's tests) ---------------

def test_the_gateways_report_binds_the_receipt_keys_and_only_the_model_behind_it_is_short():
    seen: list = []
    client = receipt_client(aci="bound", seen=seen)
    result = client.attest()
    # the signing key is in the keyset the gateway's quote binds: the gateway's, so the model behind it unchecked,
    # and the GPUs the quote doesn't name
    assert result.level == "partial" and result.shortfalls == [OWN_ENCLAVE_UNCHECKED, GPUS_LOOSE]
    assert "binds its receipt keys" in result.detail
    # what was attested is the gateway
    assert result.attested == "gateway"
    assert "RedPill's TEE gateway" in what_was_attested(result)
    assert "gateway's word" in what_was_attested(result)
    assert client.keyset is not None
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) == "verified"
    asked = [r for r in seen if "/tee/attestation" in str(r.url)]
    aci = [r for r in asked if r.url.params.get("report") == "aci"]
    assert aci and all(
        len(r.url.params["nonce"]) == 64 and r.url.params["nonce"] == r.url.params["nonce"].lower() for r in asked)
    assert len({r.url.params["nonce"] for r in asked}) == len(asked), "a fresh nonce for each"
    assert aci[0].extensions["timeout"]["read"] == 90.0, "Chutes' evidence can take a minute"


def test_a_reply_is_checked_against_every_key_the_gateways_quote_binds():
    """Any e2ee key of the keyset the gateway's quote binds may sign a record, and no other key."""
    assert receipt_client(aci="bound", also=5, signer=5).check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "verified"
    # without the gateway's report only the attested signing key counts
    assert receipt_client(also=5, signer=5).check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "failed"
    assert receipt_client(aci="bound", also=5, signer=6).check_reply("req_9", sent_at=SENT, body_hash=streamed()) == "failed"


def test_a_gateway_report_for_another_nonce_is_refused():
    with pytest.raises(TeeRefused, match="gateway didn't bind its keys to our nonce"):
        receipt_client(aci="unbound")


def test_without_the_gateways_report_the_receipt_keys_are_named_short():
    result = receipt_client(aci="400").attest()
    assert RECEIPT_KEYS_LOOSE in result.shortfalls


def test_a_gateway_whose_keys_dont_hold_the_signing_key_counts_for_nothing():
    client = receipt_client(aci="bound", tied="none")
    result = client.attest()
    assert RECEIPT_KEYS_LOOSE in result.shortfalls
    assert "don't include the signing key" in result.detail
    assert client.keyset is None


def test_a_gateway_report_whose_keys_have_expired_is_refused():
    with pytest.raises(TeeRefused, match="attested keys expired"):
        receipt_client(aci="bound", not_after=1)


RELAYED = {
    "attestation_type": "chutes",
    "nonce": "f9" * 32,
    "all_attestations": [{"intel_quote": "", "gpu_evidence": []}],
}


def test_the_gateway_stands_in_for_a_model_whose_own_evidence_was_relayed():
    """Live, TEE/deepseek-v3.2: its own report is Chutes' for the relay's nonce, its replies RedPill's, with
    receipts."""
    client = receipt_client(aci="bound", plain=lambda nonce: (200, RELAYED))
    result = client.attest()
    assert result.level == "partial" and result.shortfalls == ["no GPU evidence", OWN_ENCLAVE_UNCHECKED]
    assert "the gateway that answers it is attested instead" in result.detail
    assert result.attested == "gateway"
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) == "verified"
    # Without the gateway, refused as before.
    with pytest.raises(TeeRefused, match="nonce the relay chose"):
        receipt_client(aci="400", plain=lambda nonce: (200, RELAYED))


# How the keys that sign receipts come to be known: the gateway's own report, a quote that binds them, or
# published beside a key the quote binds; and through the gateway alone.
KEYS_KNOWN = {"report": {"aci": "bound"}, "statement": {"tied": "statement"}, "published": {"tied": "e2ee"},
              "alone": {"aci": "bound", "plain": lambda nonce: (200, RELAYED)}}


@pytest.mark.parametrize("known", KEYS_KNOWN.values(), ids=KEYS_KNOWN)
def test_leaving_a_replys_receipt_out_never_reads_better_than_sending_it(known):
    """The receipt is what dates a reply, and says that the model's machine was verified. An earlier reply handed
    back, or one whose machine wasn't verified, failed with its receipt and was "verified" with it cut, but for a
    model attested through the gateway alone (until Dec 30 2026; SealedLore 4f3d47d1)."""
    def mark(body=STREAM, **server):
        try:
            return str(receipt_client(**known, **server).check_reply(
                "req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(body)))
        except ProviderError as exc:
            assert "no receipt" in str(exc)
            return "unchecked"

    assert mark() == "verified"
    for bad in ({"served_at": int(SENT) - 86_400}, {"upstream": "failed"}):
        assert mark(**bad) == "failed"
        assert mark(**bad, with_receipt=False) == "unchecked"
    assert mark(with_receipt=False) == "unchecked"
    # what the record itself shows false still fails, receipt or none
    assert mark(b"other bytes", with_receipt=False) == "failed"


def test_a_receipt_no_attested_key_can_be_held_to_is_no_receipt():
    """The keyset is tied to nothing, or names no time it holds until (`_take_keyset`)."""
    for server in ({"tied": "none"}, {"tied": "statement", "not_after": "undated"},
                   {"aci": "bound", "not_after": "undated", "plain": lambda nonce: (200, RELAYED)}):
        unread = receipt_client(**server)
        assert unread.keyset is None
        with pytest.raises(ProviderError, match="no attested key signs receipts"):
            unread.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed())
    assert "receipt keys expired" in receipt_client(tied="statement", not_after="undated").attest().shortfalls
    # nor is a model whose replies can't be compared any the better for it
    rebuilt = receipt_client("TEE/gemma-4-31b-it", tied="statement", with_receipt=False)
    with pytest.raises(ProviderError, match="no receipt"):
        rebuilt.check_reply("req_9", sent_at=SENT, body_hash=streamed())


def test_a_slow_attestation_is_asked_again_with_a_new_nonce_then_the_gateway_stands_in():
    timeout = {
        "error": "RedPill attestation service took too long to respond. Please retry.",
        "code": "tee_attestation_upstream_timeout",
    }
    asked: list[str] = []

    def once(nonce):
        asked.append(nonce)
        return (504, timeout) if len(asked) == 1 else (200, RELAYED)

    receipt_client(aci="bound", plain=once)
    assert len(asked) == 2 and asked[0] != asked[1]
    always = receipt_client(aci="bound", plain=lambda nonce: (504, timeout))
    assert always.attest().shortfalls == ["no GPU evidence", OWN_ENCLAVE_UNCHECKED]
    with pytest.raises(TeeRefused, match="provider's side"):
        receipt_client(aci="400", plain=lambda nonce: (504, timeout))


def test_only_a_relay_or_a_timeout_has_the_gateway_stand_in():
    """Not a rate limit, an outage or nano-gpt's error: a model Chutes answers first would then be sent to
    instances not attested this time. (Live, a 429 on TEE/gemma-4-31b-it's own report had the gateway stand
    in under SealedLore's rule, which takes any failure.)"""
    for status, body, refusal in (
        (429, {"error": "Rate limit exceeded"}, "couldn't be fetched: .*429"),
        (502, {"error": "Unable to reach RedPill attestation service"}, "provider's side"),
        (200, {"error": "unavailable"}, "couldn't attest"),
    ):
        with pytest.raises(TeeRefused, match=refusal):
            receipt_client(aci="bound", plain=lambda nonce, s=status, b=body: (s, b))


def test_a_chutes_model_with_the_gateway_checks_the_replies_redpill_answers(instances):
    """Chutes answers first and signs nothing; a reply RedPill answers instead names its receipt, checked
    against the gateway's bound keys."""
    from davibemanager.llm.tee import GATEWAY_UNCHECKED, OWN_ENCLAVE_UNCHECKED

    client = receipt_client(model="TEE/glm-5.1", aci="bound", plain=lambda nonce: (200, instances.body(nonce)))
    result = client.attest()
    # a request may go through the gateway, whose host is its word: short of that, as any the gateway answers
    assert result.level == "partial" and result.instances and result.shortfalls == [OWN_ENCLAVE_UNCHECKED]
    assert "then the gateway's word in its receipt" in result.detail
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) == "verified"
    with pytest.raises(ProviderError, match="signs no replies"):
        client.check_reply("req_9", sent_at=SENT, body_hash=streamed())
    # Chutes alone (report=aci answers 400): whole and unsigned, as before.
    alone = receipt_client(model="TEE/kimi-k3", aci="400", plain=lambda nonce: (200, instances.body(nonce)))
    assert alone.attest().level == "full"
    with pytest.raises(ProviderError, match="signs no replies"):
        alone.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed())
    # No report for another reason (a rate limit, as live): whether the gateway may answer isn't known, and an
    # outage never reads better than the report would
    unheard = receipt_client(model="TEE/glm-5.1", aci="429", plain=lambda nonce: (200, instances.body(nonce)))
    result = unheard.attest()
    assert result.level == "partial" and result.shortfalls == [GATEWAY_UNCHECKED] and "HTTP 429" in result.detail
    with pytest.raises(ProviderError, match="signs no replies"):
        unheard.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed())


# --- every TEE reply through the gateway, checked once it has gone on ------------------------------

def _stream_of(stream: bytes, receipt: str | None = "rcpt-1", route: str | None = None, altered: str | None = None):
    """NanoGPT's chat completions endpoint, streaming `stream` as it is, naming its receipt (and a route)."""
    from davibemanager.llm.client import LLMClient

    asked = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(json.loads(request.content))
        return httpx.Response(200, content=stream, headers={
            "content-type": "text/event-stream", **({"X-Receipt-Id": receipt} if receipt else {}),
            **({"X-TEE-Verification-Route": route} if route else {}),
            **({"X-NanoGPT-TEE-Response": altered} if altered else {})})
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return (lambda prov, model="": LLMClient(prov.base_url, "k", http)), asked


def _tee_models(seen: list, told: list, logged: list, **server):
    from davibemanager.config import Config, Provider
    from davibemanager.models import Models

    cfg = Config(providers=[Provider("NanoGPT", "https://nano-gpt.com/api/v1")])
    m = Models(cfg, save_config=lambda c: None, emit=lambda kind, **d: told.append((kind, d)),
               log=lambda event, **d: logged.append((event, d)))
    m.key = lambda prov: "k"
    server.setdefault("served_at", None)        # the app's own request, dated by this computer's clock: served now
    m.tee_factory = lambda base, key, model: TeeClient(
        base, key, model, client=receipt_server(seen=seen, **server), intel=lambda raw, session: UP_TO_DATE,
        nvidia=lambda answer, nonce, session: 8)
    return m, cfg.providers[0]


async def _ask_through_gateway(tmp_path, models, prov, client_factory, times=1, stream=True, checked=True):
    """Claude Code's request for TEE/glm-5.3-flash through the gateway, `times` times; with `checked`, each waited for
    until its reply's check has come (else a moment, for one that shouldn't come). What it said, and its events."""
    from davibemanager.gateway import Gateway, Upstream

    models.client_factory = client_factory
    log = []
    g = Gateway(tmp_path / "gw", lambda: Upstream(
        "https://nano-gpt.com/api/v1", "bearer", lambda: "k", ("TEE/glm-5.3-flash",), provider="NanoGPT",
        chat=lambda m: models.client(prov, m), guard=lambda m: models.tee_guard(prov, m),
        reply_check=lambda m: models.reply_check(prov, m)),
        on_event=log.append, http=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("forwarded"))))
    await g.start()
    said = []
    try:
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(g.model_socket)), base_url="http://gw") as c:
            for _ in range(times):
                r = await c.post("/v1/messages", headers={"authorization": f"Bearer {g.token}"}, json={
                    "model": "TEE/glm-5.3-flash", "stream": stream, "messages": [{"role": "user", "content": "hi"}]})
                said.append(r.text)
                for _ in range(300 if checked else 30):
                    if checked and sum(1 for e in log if e["kind"] == "tee_reply") == len(said):
                        break
                    await asyncio.sleep(0.01)
    finally:
        await g.stop()
    return said, log


async def test_a_tee_reply_is_checked_to_its_exact_bytes_once_it_has_gone_on(tmp_path):
    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged)
    factory, asked = _stream_of(STREAM)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory)
    assert '"ok"' in said[0]                                       # Claude Code got the reply as it came
    request = next(e for e in log if e["kind"] == "model")
    check = next(e for e in log if e["kind"] == "tee_reply")
    assert request["tee"] == "checking" and check["of"] == request["id"] and check["tee"] == "verified"
    lookups = [str(r.url) for r in seen if "/tee/signature/" in str(r.url)]
    assert lookups and "rcpt-1" in lookups[-1]                     # by the receipt its stream named
    assert ("tee_reply_checked", {"model": "TEE/glm-5.3-flash", "tee": "verified", "receipt": True}) in logged
    assert not [d for kind, d in told if kind == "toast" and d.get("level") == "error"]


async def test_a_reply_whose_price_nanogpt_took_out_is_verified_and_one_changed_otherwise_fails(tmp_path, monkeypatch):
    """As NanoGPT passes on every reply RedPill serves since Dec 2026: what RedPill charged, taken out of its
    usage after it was signed, and a header saying so. Each read "failed" and had its model attested again
    before the next request (DA Assistant's fix, Dec 26 2026). Where not every price could be tried, the header
    is what tells "not verified" from "failed"."""
    from davibemanager.llm import tee_price

    monkeypatch.setattr(tee_price, "SEARCH_SECONDS", 60)         # every price is tried, however slow the machine
    changed = PRICE_TAKEN_OUT.replace(b'"ok"', b'"no"')
    untold = changed + b": " + b"x" * tee_price.AFTER_USAGE_MOST_BYTES + b"\n\n"
    for number, (stream, says, found) in enumerate([
            (PRICE_TAKEN_OUT, "sanitized", "verified"), (changed, "sanitized", "failed"),
            (untold, "sanitized", "unchecked"), (untold, None, "failed")]):
        seen, told, logged = [], [], []
        models, prov = _tee_models(seen, told, logged, stream=SIGNED_STREAM)
        factory, asked = _stream_of(stream, altered=says)
        said, log = await _ask_through_gateway(tmp_path / str(number), models, prov, factory, times=2)
        assert [e["tee"] for e in log if e["kind"] == "tee_reply"] == [found, found]
        assert len(attested(seen)) == (2 if found == "failed" else 1)
        assert bool([d for kind, d in told if kind == "toast" and d.get("level") == "error"]) is (found == "failed")


async def test_a_model_attested_through_the_gateway_alone_is_said_in_part_and_its_replies_checked(tmp_path):
    """TEE/deepseek-v3.2 as live (Nov 10 2026): its own report relayed for the relay's nonce, the gateway attested
    for ours instead. The user is told how far that goes; each reply is checked as any other's, its route named
    on the lookups of its record, never on an attestation (made before the request, when no reply has one)."""
    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged, aci="bound", plain=lambda nonce: (200, RELAYED))
    factory, asked = _stream_of(STREAM, route="r9")
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory)
    assert [e["tee"] for e in log if e["kind"] == "tee_reply"] == ["verified"]
    partial = [d["text"] for kind, d in told if kind == "toast" and "attested, only in part" in d.get("text", "")]
    assert len(partial) == 1 and "no GPU evidence" in partial[0] and "own enclave unchecked" in partial[0]
    # what each shortfall costs, as its tooltip (the cross-app standard, Nov 14 2026)
    from davibemanager.llm.tee import OWN_ENCLAVE_UNCHECKED, SHORTFALL_COSTS
    detail = next(d["detail"] for kind, d in told if kind == "toast" and "attested, only in part" in d.get("text", ""))
    assert SHORTFALL_COSTS["no GPU evidence"] in detail and SHORTFALL_COSTS[OWN_ENCLAVE_UNCHECKED] in detail
    # what was attested is said, and what that leaves to the gateway's word (SealedLore's, Nov 11 2026)
    assert partial[0].startswith("TEE/glm-5.3-flash: TEE gateway attested, only in part (")
    assert "That machine isn't attested by DA Vibe Manager" in partial[0] and "in the clear" in partial[0]
    lookups = [r for r in seen if "/tee/signature/" in str(r.url)]
    assert lookups and all(r.headers.get("X-TEE-Verification-Route") == "r9" for r in lookups)
    assert not [r for r in seen if "/tee/attestation" in str(r.url) and "X-TEE-Verification-Route" in r.headers]


async def test_a_tee_reply_whose_record_doesnt_match_is_said_and_its_model_attested_again(tmp_path, monkeypatch):
    from davibemanager.llm import tee as tee_mod

    monkeypatch.setattr(tee_mod, "RECEIPT_RETRY_SECONDS", 0)
    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged, body_hash="sha256:" + "0" * 64)   # it signed other bytes
    factory, asked = _stream_of(STREAM)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory, times=2)
    assert all('"ok"' in text for text in said)                    # nothing held back or changed
    assert [e["tee"] for e in log if e["kind"] == "tee_reply"] == ["failed", "failed"]
    errors = [d["text"] for kind, d in told if kind == "toast" and d.get("level") == "error"]
    assert len(errors) == 1 and "didn't match the record" in errors[0] and "attested again" in errors[0]   # said once
    # attested before the first request, and again before the second, though the first was minutes fresh
    assert len(attested(seen)) == 2


async def test_a_tee_reply_that_cant_be_checked_is_unchecked_and_sends_nothing_again(tmp_path, monkeypatch):
    """A record not found is no reason to doubt the enclave (a provider that keeps none, say)."""
    from davibemanager.llm import tee as tee_mod

    monkeypatch.setattr(tee_mod, "RECEIPT_WAIT_SECONDS", 0)
    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged, not_ready=99)
    factory, asked = _stream_of(STREAM)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory, times=2)
    checks = [e for e in log if e["kind"] == "tee_reply"]
    assert [e["tee"] for e in checks] == ["unchecked", "unchecked"] and "no signature" in checks[0]["detail"]
    assert len(attested(seen)) == 1
    assert not [d for kind, d in told if kind == "toast" and d.get("level") == "error"]


async def _forward_claude(tmp_path, guard, model: str = "anthropic/claude-opus-5.5"):
    """Claude Code's request for a Claude model, which the gateway forwards to the provider's Anthropic endpoint as
    it is (never translated). What reached the provider, and what Claude Code was told."""
    from davibemanager.gateway import Gateway, Upstream

    forwarded = []

    def provider(request: httpx.Request) -> httpx.Response:
        forwarded.append(request)
        return httpx.Response(200, json={"type": "message", "content": [], "usage": {}},
                              headers={"content-type": "application/json"})
    g = Gateway(tmp_path / "gw", lambda: Upstream(
        "https://nano-gpt.com/api/v1", "bearer", lambda: "k", (model,), provider="NanoGPT",
        chat=lambda m: pytest.fail("a Claude model isn't translated"), guard=guard),
        http=httpx.AsyncClient(transport=httpx.MockTransport(provider)))
    await g.start()
    try:
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(g.model_socket)), base_url="http://gw") as c:
            r = await c.post("/v1/messages", headers={"authorization": f"Bearer {g.token}"}, json={
                "model": model, "messages": [{"role": "user", "content": "the user's own words"}]})
    finally:
        await g.stop()
    return forwarded, r


async def test_a_claude_model_marked_tee_is_attested_before_anything_is_forwarded(tmp_path):
    """A provider's tier_overrides may mark a cloud model TEE (llm/client.detect_tier: "raising standard -> tee is
    safe: a TEE model is attested before every send, failing closed"). A Claude model goes to the provider's
    Anthropic endpoint as it is, and that path skipped the guard every translated request takes: what was asked
    of it went unattested. As SealedLore's 0721878: every call to a TEE model goes through the guard."""
    guarded = []

    async def refused(model):
        guarded.append(model)
        raise RuntimeError(f"{model}'s TEE attestation didn't hold, so nothing was sent to it")
    forwarded, r = await _forward_claude(tmp_path, refused)
    assert guarded == ["anthropic/claude-opus-5.5"] and forwarded == []
    assert r.status_code == 502 and "attestation didn't hold" in r.json()["error"]["message"]
    assert r.headers.get("x-should-retry") == "false", "asking again won't help"

    async def not_tee(model):                    # the guard's answer for any other model: nothing to attest
        return None
    forwarded, r = await _forward_claude(tmp_path, not_tee)
    assert r.status_code == 200 and len(forwarded) == 1, "forwarded as ever"

    # the app's own guard (Models.tee_guard), with the provider's settings marking the model TEE: NanoGPT offers
    # no attestation for it, so nothing goes
    from davibemanager.config import Config, Provider
    from davibemanager.models import Models

    prov = Provider("NanoGPT", "https://nano-gpt.com/api/v1", tier_overrides={"anthropic/claude-opus-5.5": "tee"})
    models = Models(Config(providers=[prov]), save_config=lambda c: None, emit=lambda *a, **k: None,
                    log=lambda *a, **k: None)
    models.key = lambda p: "k"
    models.tee_factory = lambda base, key, model: client_for(attestation_status=400)
    forwarded, r = await _forward_claude(tmp_path, lambda m: models.tee_guard(prov, m))
    assert forwarded == [] and "attestation didn't hold, so nothing was sent to it" in r.json()["error"]["message"]


def _refused_with(status: int, said: dict):
    """NanoGPT's chat completions endpoint, refusing every request with `status` (no balance, say)."""
    from davibemanager.llm.client import LLMClient

    asked = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(json.loads(request.content))
        return httpx.Response(status, json=said)
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return (lambda prov, model="": LLMClient(prov.base_url, "k", http)), asked


async def test_a_tee_request_with_no_reply_at_all_is_never_logged_as_being_checked(tmp_path):
    """Refused by NanoGPT (no balance, say): no reply came, so none is checked, and Sandbox activity said "checking"
    of it for ever (DA Private Coder's 6c26aa6: the request's event names no check that won't come)."""
    for stream in (True, False):
        seen, told, logged = [], [], []
        models, prov = _tee_models(seen, told, logged)
        factory, asked = _refused_with(402, {"error": {"message": "Insufficient balance"}})
        said, log = await _ask_through_gateway(tmp_path, models, prov, factory, stream=stream, checked=False)
        assert "balance is too low" in said[0] and asked, stream
        (request,) = [e for e in log if e["kind"] == "model"]
        assert request["status"] == 402 and "tee" not in request and "id" not in request, stream
        assert not [e for e in log if e["kind"] == "tee_reply"], stream
        assert not [r for r in seen if "/tee/signature/" in str(r.url)], stream


async def test_a_tee_reply_cut_short_is_neither_checked_nor_logged_as_being_checked(tmp_path):
    """Broken off partway, it has no record to match: no check is made (_check_later), and its request was logged as
    "checking" all the same, for ever."""
    broken = STREAM.split(b"\n\n")[0] + b'\n\ndata: {"error": {"message": "context too long"}}\n\n'
    for stream in (True, False):
        seen, told, logged = [], [], []
        models, prov = _tee_models(seen, told, logged)
        factory, asked = _stream_of(broken)
        said, log = await _ask_through_gateway(tmp_path, models, prov, factory, stream=stream, checked=False)
        assert "context too long" in said[0], stream
        (request,) = [e for e in log if e["kind"] == "model"]
        assert request["status"] == 502 and "tee" not in request and "id" not in request, stream
        assert not [e for e in log if e["kind"] == "tee_reply"], stream
        assert not [r for r in seen if "/tee/signature/" in str(r.url)], stream


async def test_a_model_that_isnt_tee_is_read_as_ever_and_nothing_checked(tmp_path):
    from davibemanager.gateway import Gateway, Upstream
    from davibemanager.llm.client import TurnResult

    calls = []

    class Plain:
        async def stream(self, model, messages, tools=None, params=None, **kw):
            calls.append(kw)
            yield "open", None
            yield "text", "hello"
            yield "done", TurnResult(content="hello", finish_reason="stop")

    async def guard(model):
        return None                                                 # not a TEE model: nothing attested
    log = []
    g = Gateway(tmp_path / "gw", lambda: Upstream(
        "https://nano-gpt.com/api/v1", "bearer", lambda: "k", ("z-ai/glm-5.3",), provider="NanoGPT",
        chat=lambda m: Plain(), guard=guard, reply_check=lambda m: pytest.fail("no check for a plain model")),
        on_event=log.append, http=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("forwarded"))))
    await g.start()
    try:
        async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(g.model_socket)), base_url="http://gw") as c:
            r = await c.post("/v1/messages", headers={"authorization": f"Bearer {g.token}"}, json={
                "model": "z-ai/glm-5.3", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
    finally:
        await g.stop()
    assert "hello" in r.text and calls == [{}]
    assert "tee" not in log[-1] and "id" not in log[-1]


def test_the_stream_keeps_its_receipt_id_and_the_hash_of_every_byte():
    """Every byte, to the end: [DONE] and what comes after it too (SealedLore's test, for the client the
    gateway uses)."""
    import gzip

    from davibemanager.llm.client import LLMClient

    tail = b": a comment after the end\n\n"
    for encoded in (False, True):
        headers = {"content-type": "text/event-stream", "X-Receipt-Id": "rcpt-7", "X-TEE-Verification-Route": "r2"}
        if encoded:
            headers["content-encoding"] = "gzip"                   # hashed as decoded, as the receipt's is
        content = gzip.compress(STREAM + tail) if encoded else STREAM + tail
        http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=content, headers=headers)))

        async def collect():
            return [e async for e in LLMClient("https://nano-gpt.com/api/v1", "k", http).stream(
                "TEE/glm-5.3-flash", [{"role": "user", "content": "hi"}], exact=True)]
        events = asyncio.run(collect())
        done = events[-1][1]
        assert events[0] == ("open", None) and "".join(v for k, v in events if k == "text") == "ok"
        assert (done.id, done.receipt_id, done.tee_route, done.finish_reason) == ("req_9", "rcpt-7", "r2", "stop")
        assert done.body_hash == streamed(STREAM + tail)


def test_an_error_partway_through_an_exact_stream_is_the_sdks_error():
    from openai import APIError

    from davibemanager.llm.client import LLMClient

    body = STREAM.split(b"\n\n")[0] + b'\n\ndata: {"error": {"message": "context too long"}}\n\n'
    http = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})))

    async def collect():
        return [e async for e in LLMClient("https://nano-gpt.com/api/v1", "k", http).stream(
            "TEE/glm-5.3-flash", [{"role": "user", "content": "hi"}], exact=True)]
    with pytest.raises(APIError, match="context too long"):
        asyncio.run(collect())


async def test_the_log_marks_a_request_with_what_its_replys_check_found(env):
    engine, _, events = env
    engine._network_event({"kind": "model", "model": "TEE/glm-5.3-flash", "id": "abc123", "tee": "checking", "status": 200})
    engine._network_event({"kind": "tee_reply", "of": "abc123", "model": "TEE/glm-5.3-flash", "tee": "failed",
                           "detail": "not the text signed"})
    request = engine.network[-1]
    assert request["kind"] == "model" and request["tee"] == "failed" and request["tee_detail"] == "not the text signed"
    assert not [e for e in engine.network if e["kind"] == "tee_reply"]        # no row of its own
    assert [e["event"]["kind"] for e in events if e.get("type") == "network"][-1] == "tee_reply"   # the window's told


# --- the app's own requests to a TEE model: second opinions, update summaries, pictures described --------

async def test_a_tee_completion_is_read_as_a_stream_every_byte_hashed():
    """A stream's bytes are what NanoGPT's signed record was seen to hash, live (SealedLore, Nov 2026); a
    reply that isn't streamed never was compared. So a TEE model's one-off reply is streamed, hashed to its end."""
    from davibemanager.config import Provider

    tail = b": a comment after the end\n\n"
    factory, asked = _stream_of(STREAM + tail)
    client = factory(Provider("NanoGPT", "https://nano-gpt.com/api/v1"))
    assert await client.complete("TEE/glm-5.3-flash", [{"role": "user", "content": "hi"}], exact=True) == "ok"
    reply = client.last_reply
    assert asked[-1]["stream"] is True and (reply.id, reply.receipt_id) == ("req_9", "rcpt-1")
    assert reply.body_hash == streamed(STREAM + tail)


async def test_only_a_tee_models_one_off_reply_is_streamed_to_be_checked():
    from davibemanager.config import Config, Provider
    from davibemanager.llm.client import LLMClient
    from davibemanager.models import Models

    prov = Provider("NanoGPT", "https://nano-gpt.com/api/v1")
    m = Models(Config(providers=[prov]), save_config=lambda c: None, emit=lambda *a, **k: None, log=lambda *a, **k: None)
    factory, asked = _stream_of(STREAM)
    tee_client = factory(prov)
    assert await m.complete(tee_client, prov, "TEE/glm-5.3-flash", []) == "ok"
    assert asked[-1]["stream"] is True and tee_client.last_reply.body_hash == streamed()

    plain: list = []

    def whole(request: httpx.Request) -> httpx.Response:
        plain.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "created": 0, "model": "z-ai/glm-5.3",
                                         "choices": [{"index": 0, "finish_reason": "stop",
                                                      "message": {"role": "assistant", "content": "fine"}}]})
    client = LLMClient(prov.base_url, "k", httpx.AsyncClient(transport=httpx.MockTransport(whole)))
    assert await m.complete(client, prov, "z-ai/glm-5.3", []) == "fine"
    assert "stream" not in plain[-1] and client.last_reply is None         # asked as ever: nothing to check

    class Sealed:                    # a private model's client: sealed by the attested enclave's key, not checked
        async def complete(self, model, messages, params=None, **kwargs):
            assert kwargs == {}
            return "sealed"
    assert await m.complete(Sealed(), prov, "private/glm-5-3", []) == "sealed"


def _tee_reviewer(engine, seen: list, **server) -> list:
    """The engine's reviewer and picture describer a TEE model: attested against receipt_server, their replies
    streamed by _stream_of, and checked. What was asked of the model is returned."""
    server.setdefault("served_at", None)        # the app's own request, dated by this computer's clock: served now
    engine.models.tee_factory = lambda base, key, model: TeeClient(
        base, key, model, client=receipt_server(seen=seen, **server), intel=lambda raw, session: UP_TO_DATE,
        nvidia=lambda answer, nonce, session: 8)
    engine.models.client_factory, asked = _stream_of(STREAM)
    return asked


async def _settled(engine, kind: str, rows: int) -> list:
    for _ in range(300):
        done = [e for e in engine.network if e.get("kind") == kind and e.get("tee") not in (None, "checking")]
        if len(done) >= rows:
            return done
        await asyncio.sleep(0.01)
    raise AssertionError(f"the check of {kind}'s reply didn't come back")


def _logged() -> list:
    from davibemanager.config import data_dir

    return [json.loads(line) for line in (data_dir() / "network.jsonl").read_text().splitlines()]


async def test_a_tee_reviewers_reply_is_checked_and_marked_as_the_assistants_are(env):
    from davibemanager.llm import prompts

    engine, fake, events = env
    seen: list = []
    engine.cfg.settings.review_model = "Fake|TEE/glm-5.3-flash"
    asked = _tee_reviewer(engine, seen)
    out = await engine._review(prompts.REVIEW_PROMPT, "rm -rf ~/build", "second_opinion")
    row = next(e for e in engine.network if e.get("kind") == "review")
    assert out["text"] == "ok" and row["tee"] == "checking"           # answered at once: the check comes after
    assert asked[-1]["stream"] is True and asked[-1]["model"] == "TEE/glm-5.3-flash"
    assert row["purpose"] == "second_opinion" and row["status"] == 200 and row["id"]
    (done,) = await _settled(engine, "review", 1)
    assert done["tee"] == "verified"
    lookups = [str(r.url) for r in seen if "/tee/signature/" in str(r.url)]
    assert lookups and "rcpt-1" in lookups[-1]                        # by the receipt its stream named
    told = [e["event"] for e in events if e.get("type") == "network" and e["event"].get("kind") == "tee_reply"]
    assert told and told[-1]["of"] == row["id"] and told[-1]["tee"] == "verified"    # the window marks its row
    logged = _logged()
    assert [e["kind"] for e in logged] == ["review", "tee_reply"] and logged[1]["of"] == row["id"]
    assert not [e for e in events if e.get("type") == "toast" and e.get("level") == "error"]


async def test_a_tee_reviewers_reply_that_fails_is_said_once_and_its_model_attested_again(env):
    from davibemanager.llm import prompts

    engine, fake, events = env
    seen: list = []
    engine.cfg.settings.review_model = "Fake|TEE/glm-5.3-flash"
    _tee_reviewer(engine, seen, body_hash="sha256:" + "0" * 64)       # it signed other bytes
    for n in (1, 2):
        out = await engine._review(prompts.REVIEW_PROMPT, "rm -rf ~/build", "changelog_summary")
        assert out["text"] == "ok"                                    # nothing held back or changed
        await _settled(engine, "review", n)
    assert [e["tee"] for e in engine.network if e.get("kind") == "review"] == ["failed", "failed"]
    errors = [e["text"] for e in events if e.get("type") == "toast" and e.get("level") == "error"]
    assert len(errors) == 1 and "didn't match the record" in errors[0]          # said once
    # attested before the first, and again before the second, though the first was minutes fresh
    assert len(attested(seen)) == 2


async def test_a_tee_reviewer_whose_attestation_fails_is_sent_nothing(env):
    from davibemanager.models import UserError
    from davibemanager.llm import prompts

    engine, fake, events = env
    engine.cfg.settings.review_model = "Fake|TEE/glm-5.3-flash"
    engine.models.tee_factory = lambda base, key, model: client_for(attestation_status=400)
    engine.models.client_factory, asked = _stream_of(STREAM)
    with pytest.raises(UserError, match="attestation didn't hold, so nothing was sent"):
        await engine._review(prompts.REVIEW_PROMPT, "rm -rf ~/build", "second_opinion")
    assert asked == []
    row = next(e for e in engine.network if e.get("kind") == "review")
    assert row["status"] == 502 and "attestation" in row["error"] and "tee" not in row


async def test_a_reviewer_that_isnt_tee_is_asked_as_ever_and_nothing_checked(env):
    from davibemanager.llm import prompts

    engine, fake, events = env
    fake.completions.append("Looks fine.\nVERDICT: proceed")
    out = await engine._review(prompts.REVIEW_PROMPT, "ls", "second_opinion")
    assert out["text"].startswith("Looks fine") and "stream" not in fake.requests[-1]
    row = next(e for e in engine.network if e.get("kind") == "review")
    assert row["status"] == 200 and "tee" not in row and "id" not in row


async def test_a_tee_picture_describer_is_attested_first_and_its_reply_checked(env):
    engine, fake, events = env
    seen: list = []
    engine.cfg.settings.builder_vision_model = "TEE/qwen2.5-vl-72b-instruct"
    asked = _tee_reviewer(engine, seen)
    assert await engine._describe_image("data:image/png;base64,iVBORw0KGgo=", "checking the zoom box") == "ok"
    attested = [i for i, r in enumerate(seen) if "/tee/attestation" in str(r.url)]
    assert attested and asked and asked[-1]["stream"] is True         # attested, then the picture went
    row = next(e for e in engine.network if e.get("kind") == "vision")
    assert row["tee"] == "checking" and row["model"] == "TEE/qwen2.5-vl-72b-instruct"
    (done,) = await _settled(engine, "vision", 1)
    assert done["tee"] == "verified"


async def test_a_tee_picture_describer_whose_attestation_fails_is_sent_nothing(env):
    engine, fake, events = env
    engine.cfg.settings.builder_vision_model = "TEE/qwen2.5-vl-72b-instruct"
    engine.models.tee_factory = lambda base, key, model: client_for(attestation_status=400)
    engine.models.client_factory, asked = _stream_of(STREAM)
    with pytest.raises(Exception, match="attestation didn't hold, so nothing was sent"):
        await engine._describe_image("data:image/png;base64,iVBORw0KGgo=", "checking the zoom box")
    assert asked == []                                                # the picture never went
    row = next(e for e in engine.network if e.get("kind") == "vision")
    assert row["status"] == 502 and "attestation" in row["error"]


# --- who ran the model: RedPill's session records (Settings → TEE models; SealedLore's tests, 44e145d) -----------

TINFOIL = {
    "api_version": "aci/1",
    "upstream_name": "tinfoil",
    "verifier_id": "private-ai-verifier/tinfoil/v1",
    "claims": {
        "extra": {"evidence_scope": "router"},
        "no_unattested_accelerators": {"status": "unknown"},
    },
    "established_at": 1_799_999_000,
    "expires_at": 1_800_002_600,
}


@pytest.fixture
def no_records_kept(monkeypatch):
    """Each test reads RedPill's records afresh: they are kept a process."""
    from davibemanager.llm import tee

    monkeypatch.setattr(tee, "_records", {})


def redpill_asked(seen) -> list:
    from davibemanager.llm import tee

    return [r for r in seen if str(r.url).startswith(tee.SESSION_RECORDS)]


def test_a_reply_names_its_provider_by_redpills_record_read_once_a_session(no_records_kept):
    """The author, Nov 11 2026: name the reply's upstream, by choice, saying it goes to api.redpill.ai directly.
    The receipt the attested gateway signed names the session by the record's sha256, so the record is believed
    only as the receipt names it."""
    import hashlib

    from davibemanager.llm import tee
    from davibemanager.llm.tee import upstream_label, upstream_words

    seen: list = []
    client = receipt_client(aci="bound", session=TINFOIL, seen=seen)
    found = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert found.mark == "verified"
    upstream = found.upstream
    assert (upstream.name, upstream.scope, upstream.gpus, upstream.model) == ("tinfoil", "router", "unknown", "m")
    assert upstream_label(upstream) == "Tinfoil"
    words = upstream_words(upstream)
    assert "its router" in words and "doesn't say whether every GPU on it is attested" in words
    assert "RedPill's word, fetched from api.redpill.ai" in words
    asked = redpill_asked(seen)
    assert len(asked) == 1 and asked[0].method == "GET"
    assert str(asked[0].url) == tee.SESSION_RECORDS + hashlib.sha256(tee._canonical(TINFOIL)).hexdigest()
    assert str(asked[0].url).startswith("https://api.redpill.ai/")
    sent = {k.lower() for k in asked[0].headers}
    assert "authorization" not in sent and "x-tee-verification-route" not in sent, "no key goes to RedPill"
    # The next reply in the same session reads no record again; one not asked to name its provider asks
    # nothing of RedPill at all.
    again = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert again.upstream.name == "tinfoil"
    assert client.check_reply("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed()) == "verified"
    assert len(redpill_asked(seen)) == 1


@pytest.mark.parametrize(
    "claims, gpus",
    [
        ({"no_unattested_accelerators": {"status": "asserted"}}, "asserted"),
        ({"gpu_attested": {"status": "asserted"}}, "asserted"),  # a gateway from before RedPill renamed it
        ({"no_unattested_accelerators": {"status": "refuted"}, "gpu_attested": {"status": "asserted"}}, "refuted"),
    ],
)
def test_the_gpu_claim_is_read_by_its_new_name_or_its_old_one(no_records_kept, claims, gpus):
    from davibemanager.llm.tee import upstream_words

    record = {**TINFOIL, "claims": {"extra": {"evidence_scope": "router"}, **claims}}
    client = receipt_client(aci="bound", session=record)
    found = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert found.upstream.gpus == gpus
    said = {"asserted": "RedPill's verifier found no GPU or NVSwitch on it outside its attestation",
            "refuted": "RedPill's record says a GPU or NVSwitch on it isn't attested"}[gpus]
    assert said in upstream_words(found.upstream)


def test_a_provider_label_is_redpills_name_without_its_number():
    from davibemanager.llm.tee import TeeUpstream, upstream_label

    assert upstream_label(TeeUpstream(name="phala-244")) == "Phala"
    assert upstream_label(TeeUpstream(name="near-ai")) == "NEAR AI"
    assert upstream_label(TeeUpstream(name="somebody-new")) == "somebody-new"


@pytest.mark.parametrize(
    "server, note",
    [
        ({"session_body": b'{"upstream_name": "chutes"}'}, "isn't the one the receipt names"),
        ({"session_headers": {"content-length": "3424330"}}, "3,424 KB, more than is read"),
        ({"session_body": b" " * 1_000_001}, "1,000 KB, more than is read for one reply"),
        ({"session_body": [b" " * 600_000, b" " * 600_000]}, "its record is more than is read for one reply"),
        ({"session_status": 503}, "answered HTTP 503"),
        ({"session_status": 308, "session_headers": {"location": "https://elsewhere.example/s"}}, "answered HTTP 308"),
        ({"session_body": b"not json"}, "couldn't be read"),
        # nested past what Python's reader takes (RecursionError, not ValueError): a name not read, never the mark
        ({"session_body": b"[" * 100_000 + b"]" * 100_000}, "couldn't be read"),
    ],
)
def test_a_record_that_cant_be_read_or_believed_names_nobody(no_records_kept, server, note):
    """Never a failed reply: the mark is the gateway's check, and stands."""
    seen: list = []
    client = receipt_client(aci="bound", session=TINFOIL, seen=seen, **server)
    found = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert found.mark == "verified"
    assert found.upstream.name == "" and note in found.upstream.note
    assert len(redpill_asked(seen)) == 1, "nothing followed, nothing asked again"


def test_redpills_record_is_fetched_by_the_tee_clients_own_rules(no_records_kept):
    """As Intel's and NVIDIA's are (llm/secure_http.make_client): a redirect to anywhere insecure is refused, and
    none is followed."""
    seen: list = []
    client = receipt_client(aci="bound", session=TINFOIL, seen=seen, guarded=True, session_status=302,
                            session_headers={"location": "http://redpill.example/v1/aci/sessions/x"})
    found = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert found.mark == "verified" and found.upstream.name == ""
    assert "refusing to send over an insecure connection" in found.upstream.note
    assert len(redpill_asked(seen)) == 1


def test_a_reply_served_outside_the_session_its_receipt_names_names_nobody(no_records_kept):
    stale = {**TINFOIL, "expires_at": 1_799_999_500}
    client = receipt_client(aci="bound", session=stale)
    found = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert found.mark == "verified" and "outside the session" in found.upstream.note


def test_a_model_chutes_serves_is_never_looked_up(no_records_kept, instances):
    """A Chutes instance has a session of its own, 3.4 MB for deepseek-v3.2, and replies spread over the
    instances: megabytes nearly every message. A reply RedPill's gateway answers for one isn't looked up either."""
    seen: list = []
    client = receipt_client(model="TEE/glm-5.1", aci="bound", plain=lambda nonce: (200, instances.body(nonce)),
                            session=TINFOIL, seen=seen)
    found = client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert found.mark == "verified" and found.upstream.name == "" and "Chutes serves" in found.upstream.note
    assert redpill_asked(seen) == []


def test_a_session_named_by_a_receipt_not_read_is_never_looked_up(no_records_kept):
    seen: list = []
    client = receipt_client(tied="none", session=TINFOIL, seen=seen)
    with pytest.raises(ProviderError, match="no attested key signs receipts"):
        client.check("req_9", sent_at=SENT, receipt_id="rcpt-1", body_hash=streamed(), name_upstream=True)
    assert redpill_asked(seen) == []


def test_at_most_64_records_are_kept(no_records_kept):
    import hashlib

    from davibemanager.llm import tee

    records = [{"upstream_name": f"p-{n}", "established_at": 0, "expires_at": 1} for n in range(tee.SESSION_RECORDS_KEPT + 1)]
    by_id = {hashlib.sha256(tee._canonical(r)).hexdigest(): r for r in records}
    asked: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        return httpx.Response(200, json=by_id[str(request.url).rsplit("/", 1)[1]])
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        ids = list(by_id)
        for session in ids:
            tee._session_record(http, session)
        assert len(tee._records) == tee.SESSION_RECORDS_KEPT and ids[0] not in tee._records
        tee._session_record(http, ids[-1])
    assert len(asked) == len(ids), "the newest read once"


async def test_a_reply_names_its_provider_only_when_settings_ask(tmp_path, no_records_kept):
    """Off by default (Settings → TEE models): asking RedPill goes to api.redpill.ai directly, so nothing asks it
    unless the user chose to. Every reply whose mark Sandbox activity shows is named once asked: the assistant's,
    here through the gateway."""
    seen, told, logged = [], [], []
    now = int(time.time())          # the app's own request is dated by this computer's clock, and served in this session
    session = {**TINFOIL, "established_at": now - 1000, "expires_at": now + 2600}
    models, prov = _tee_models(seen, told, logged, aci="bound", session=session)
    assert models.cfg.settings.tee_name_upstreams is False
    factory, asked = _stream_of(STREAM)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory)
    (check,) = [e for e in log if e["kind"] == "tee_reply"]
    assert check["tee"] == "verified" and "upstream" not in check and redpill_asked(seen) == []
    models.cfg.settings.tee_name_upstreams = True
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory)
    (check,) = [e for e in log if e["kind"] == "tee_reply"]
    up = check["upstream"]
    assert check["tee"] == "verified" and (up["name"], up["label"], up["scope"], up["note"]) == ("tinfoil", "Tinfoil", "router", "")
    assert up["words"].startswith("Run by Tinfoil (as m): RedPill's record") and "fetched from api.redpill.ai" in up["words"]
    assert len(redpill_asked(seen)) == 1
    assert [d for event, d in logged if event == "tee_reply_checked"][-1]["upstream"]["name"] == "tinfoil"


async def test_a_reply_whose_provider_wasnt_named_says_why_and_keeps_its_mark(tmp_path, no_records_kept):
    seen, told, logged = [], [], []
    models, prov = _tee_models(seen, told, logged, aci="bound", session=TINFOIL, session_status=503)
    models.cfg.settings.tee_name_upstreams = True
    factory, asked = _stream_of(STREAM)
    said, log = await _ask_through_gateway(tmp_path, models, prov, factory)
    (check,) = [e for e in log if e["kind"] == "tee_reply"]
    assert check["tee"] == "verified" and check["upstream"]["label"] == ""
    assert check["upstream"]["words"] == "The provider that ran it wasn't named: api.redpill.ai answered HTTP 503."


async def test_the_log_marks_a_request_with_who_ran_its_model(env):
    engine, _, events = env
    engine._network_event({"kind": "review", "model": "TEE/qwen3.8-27b", "id": "abc123", "tee": "checking", "status": 200})
    upstream = {"name": "phala-244", "label": "Phala", "words": "Run by Phala: RedPill's record …"}
    engine._network_event({"kind": "tee_reply", "of": "abc123", "model": "TEE/qwen3.8-27b", "tee": "verified",
                           "upstream": upstream})
    request = engine.network[-1]
    assert request["tee"] == "verified" and request["tee_upstream"] == upstream
    assert _logged()[-1]["upstream"] == upstream                         # network.jsonl keeps the check as it came


async def test_naming_a_tee_replys_provider_is_a_setting_off_by_default(env):
    from davibemanager import config as config_mod

    engine, _, events = env
    assert config_mod.Settings().tee_name_upstreams is False
    engine.save_settings({"tee_name_upstreams": True})
    assert engine.cfg.settings.tee_name_upstreams is True
    assert config_mod.from_dict(engine.cfg.to_dict()).settings.tee_name_upstreams is True
    engine.save_settings({"tee_name_upstreams": False})
    assert engine.cfg.settings.tee_name_upstreams is False


def test_a_gateway_report_that_cant_be_read_is_no_report_and_falls_short(instances):
    """A 200 to report=aci in a shape that can't be read is no report, as an outage is, and whether
    the gateway may answer isn't known: GATEWAY_UNCHECKED (the standard every DA app keeps, Nov 14
    2026; DA Toolkit's copy). It was taken as RedPill not serving the model, and a Chutes model read
    in full."""
    from davibemanager.llm.tee import GATEWAY_UNCHECKED

    client = receipt_client(model="TEE/glm-5.1", aci="shapeless", plain=lambda nonce: (200, instances.body(nonce)))
    result = client.attest()
    assert result.level == "partial" and result.shortfalls == [GATEWAY_UNCHECKED]
    assert "shape that can be read" in result.detail


@pytest.mark.parametrize("not_after", [True, False, 1.5e9, None, "2100-01-01"])
def test_a_keyset_whose_time_isnt_an_integer_is_unused_never_refused_as_expired(not_after):
    """Only an integer in the past refuses (never a bool: Python counts True as 1, which read as
    1970 and refused the attestation); anything else leaves the receipt keys unused, short of them."""
    client = receipt_client(tied="statement", not_after=not_after)
    result = client.attest()
    assert client.keyset is None and "receipt keys expired" in result.shortfalls
    with pytest.raises(TeeRefused, match="attested keys expired"):
        receipt_client(tied="statement", not_after=1_000_000_000)


def test_every_shortfall_says_what_it_costs():
    """Every shortfall the attestation can name has its own words saying what it costs (the cross-app
    standard, Nov 14 2026: each one's tooltip), carried in the attestation as it is shown (DA Toolkit's copy)."""
    import re
    from pathlib import Path

    from davibemanager.llm import tee

    named = set(re.findall(r'fall_short\("([^"{]+)"\)', Path(tee.__file__).read_text()))
    named |= {tee.OWN_ENCLAVE_UNCHECKED, tee.GATEWAY_UNCHECKED, tee.RECEIPT_KEYS_LOOSE, tee.GPUS_LOOSE}
    for what in named:
        assert what in tee.SHORTFALL_COSTS and len(tee.SHORTFALL_COSTS[what]) > len(what) + 30, what
    assert "below up to date" in tee.shortfall_cost("Intel TCB OutOfDate")
    att = tee.Attestation(shortfalls=[tee.GPUS_LOOSE, "receipt keys expired"])
    assert att.to_dict()["costs"] == [tee.SHORTFALL_COSTS[tee.GPUS_LOOSE], tee.SHORTFALL_COSTS["receipt keys expired"]]
