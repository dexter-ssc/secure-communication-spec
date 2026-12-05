#!/usr/bin/env python3
"""Generate the DSSC/1 shared test vectors in test-vectors/v1/.

Usage:  python3 tools/generate_vectors.py [--check]

With --check the vectors are regenerated in memory and compared with the
files on disk; the command fails if they differ. All randomness is replaced
by fixed values derived from labels, and ECDSA uses RFC 6979, so output is
reproducible.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "reference"))

import dssc_ref as d  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "test-vectors" / "v1"

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def fixed(label: str, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"dssc-test-vector:{label}:{counter}".encode()).digest()
        counter += 1
    return out[:length]


def scalar(label: str) -> bytes:
    k = int.from_bytes(fixed(label, 32), "big") % (P256_N - 1) + 1
    return k.to_bytes(32, "big")


def hx(b: bytes) -> str:
    return b.hex()


def dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Fixed parameters shared by all files
# ---------------------------------------------------------------------------

ISSUED_AT = 1764930000
TTL = 900
INTERVAL = 300
EXPIRES_AT = ISSUED_AT + TTL
CLIENT_ID = "web-client-01"
ORIGIN = "https://app.example.com"
SIGNING_KEY_ID = "srv-2026-12"
SERVER_ID = "https://api.example.com"
SUBJECT = "user-1001"

CLIENT_EPH = d.private_key_from_scalar(scalar("client-ephemeral"))
SERVER_EPH = d.private_key_from_scalar(scalar("server-ephemeral"))
SIGNING = d.private_key_from_scalar(scalar("server-signing"))
OTHER_SIGNING = d.private_key_from_scalar(scalar("other-signing"))
CLIENT_NONCE = fixed("client-nonce", 32)
SERVER_NONCE = fixed("server-nonce", 32)
SESSION_ID = d.b64e(fixed("session-id", 18))
OTHER_SESSION_ID = d.b64e(fixed("other-session-id", 18))

REGISTRY = {
    "web-client-01": {"type": "browser", "allowed_origins": [ORIGIN], "allow_unauthenticated": False, "enabled": True},
    "svc-ledger": {"type": "service", "allowed_origins": [], "allow_unauthenticated": False, "enabled": True},
    "public-web": {"type": "browser", "allowed_origins": [ORIGIN], "allow_unauthenticated": True, "enabled": True},
    "disabled-client": {"type": "browser", "allowed_origins": [ORIGIN], "allow_unauthenticated": False, "enabled": False},
}


def handshake_request(client_id=CLIENT_ID, **overrides) -> dict:
    req = {
        "version": 1,
        "suite": d.SUITE,
        "client_id": client_id,
        "client_public_key": d.b64e(d.public_raw(CLIENT_EPH)),
        "client_nonce": d.b64e(CLIENT_NONCE),
    }
    req.update(overrides)
    return req


def server_ctx(origin=ORIGIN, subject=SUBJECT) -> d.ServerHandshakeContext:
    return d.ServerHandshakeContext(
        server_id=SERVER_ID, registry=REGISTRY, origin=origin, subject=subject, now=ISSUED_AT,
        session_ttl=TTL, rotation_interval=INTERVAL, signing_key=SIGNING,
        signing_key_id=SIGNING_KEY_ID, server_ephemeral=SERVER_EPH,
        server_nonce=SERVER_NONCE, session_id=SESSION_ID,
    )


_, RECORD = d.server_handshake(dumps(handshake_request()).encode(), server_ctx())
MASTER = RECORD["master"]


# ---------------------------------------------------------------------------
# primitives.json
# ---------------------------------------------------------------------------

def gen_primitives() -> dict:
    hkdf_cases = [
        {"name": "RFC 5869 A.1", "ikm": "0b" * 22, "salt": "000102030405060708090a0b0c",
         "info": "f0f1f2f3f4f5f6f7f8f9", "length": 42},
        {"name": "RFC 5869 A.2",
         "ikm": bytes(range(0x00, 0x50)).hex(),
         "salt": bytes(range(0x60, 0xB0)).hex(),
         "info": bytes(range(0xB0, 0x100)).hex(), "length": 82},
        {"name": "RFC 5869 A.3", "ikm": "0b" * 22, "salt": "", "info": "", "length": 42},
    ]
    for c in hkdf_cases:
        c["okm"] = hx(d.hkdf(bytes.fromhex(c["ikm"]), bytes.fromhex(c["salt"]),
                             bytes.fromhex(c["info"]), c["length"]))
    # Published values from RFC 5869 appendix A.
    assert hkdf_cases[0]["okm"] == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    assert hkdf_cases[2]["okm"] == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    gcm_cases = [
        {"name": "GCM spec test case 13", "key": "00" * 32, "nonce": "00" * 12, "aad": "", "plaintext": ""},
        {"name": "GCM spec test case 14", "key": "00" * 32, "nonce": "00" * 12, "aad": "", "plaintext": "00" * 16},
        {"name": "GCM spec test case 16",
         "key": "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
         "nonce": "cafebabefacedbaddecaf888",
         "aad": "feedfacedeadbeeffeedfacedeadbeefabaddad2",
         "plaintext": ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                       "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")},
    ]
    for c in gcm_cases:
        out = AESGCM(bytes.fromhex(c["key"])).encrypt(
            bytes.fromhex(c["nonce"]), bytes.fromhex(c["plaintext"]), bytes.fromhex(c["aad"]))
        c["ciphertext"] = hx(out[:-16])
        c["tag"] = hx(out[-16:])
    # Published values from the GCM specification (McGrew & Viega).
    assert gcm_cases[0]["tag"] == "530f8afbc74536b9a963b4f1c4cb738b"
    assert gcm_cases[1]["ciphertext"] == "cea7403d4d606b6e074ec5d3baf39d18"
    assert gcm_cases[1]["tag"] == "d0d1c8a799996bf0265b98b5d48ab919"
    assert gcm_cases[2]["tag"] == "76fc6ece0f4e1768cddf8853bb2d551b"

    a = d.private_key_from_scalar(scalar("ecdh-a"))
    b = d.private_key_from_scalar(scalar("ecdh-b"))
    a_pub, b_pub = d.public_raw(a), d.public_raw(b)
    z = d.ecdh(a, b_pub)
    assert z == d.ecdh(b, a_pub)
    off_curve = bytearray(b_pub)
    off_curve[-1] ^= 0x01
    compressed = bytes([0x02 + (b_pub[-1] & 1)]) + b_pub[1:33]
    ecdh_cases = [
        {"name": "valid", "private_key": hx(scalar("ecdh-a")), "public_key": d.b64e(b_pub),
         "valid": True, "shared_secret": hx(z)},
        {"name": "point not on curve", "private_key": hx(scalar("ecdh-a")),
         "public_key": d.b64e(bytes(off_curve)), "valid": False},
        {"name": "compressed point", "private_key": hx(scalar("ecdh-a")),
         "public_key": d.b64e(compressed), "valid": False},
        {"name": "point at infinity encoding", "private_key": hx(scalar("ecdh-a")),
         "public_key": d.b64e(b"\x00"), "valid": False},
        {"name": "65 zero bytes after prefix", "private_key": hx(scalar("ecdh-a")),
         "public_key": d.b64e(b"\x04" + b"\x00" * 64), "valid": False},
    ]
    for c in ecdh_cases[1:]:
        try:
            d.ecdh(a, d.b64d(c["public_key"]))
            raise AssertionError(c["name"])
        except ValueError:
            pass

    msg = b"DSSC/1 ECDSA test message"
    sig = d.sign_p1363(SIGNING, msg)
    pub = d.public_raw(SIGNING)
    bad = bytearray(sig)
    bad[10] ^= 0x40
    ecdsa_cases = [
        {"name": "valid", "public_key": d.b64e(pub), "message": hx(msg), "signature": d.b64e(sig), "valid": True},
        {"name": "modified signature", "public_key": d.b64e(pub), "message": hx(msg),
         "signature": d.b64e(bytes(bad)), "valid": False},
        {"name": "modified message", "public_key": d.b64e(pub), "message": hx(msg + b"!"),
         "signature": d.b64e(sig), "valid": False},
        {"name": "wrong key", "public_key": d.b64e(d.public_raw(OTHER_SIGNING)), "message": hx(msg),
         "signature": d.b64e(sig), "valid": False},
        {"name": "63-byte signature", "public_key": d.b64e(pub), "message": hx(msg),
         "signature": d.b64e(sig[:63]), "valid": False},
        {"name": "DER-encoded signature", "public_key": d.b64e(pub), "message": hx(msg),
         "signature": d.b64e(d.encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                                    int.from_bytes(sig[32:], "big"))),
         "valid": False},
    ]
    for c in ecdsa_cases:
        assert d.verify_p1363(d.b64d(c["public_key"]), bytes.fromhex(c["message"]),
                              d.b64d(c["signature"])) == c["valid"], c["name"]

    b64_cases = [
        {"input": "", "valid": True, "bytes": ""},
        {"input": "AA", "valid": True, "bytes": "00"},
        {"input": "AAE", "valid": True, "bytes": "0001"},
        {"input": "AAEC", "valid": True, "bytes": "000102"},
        {"input": "-_-_", "valid": True, "bytes": "fbffbf"},
        {"input": "AA==", "valid": False},
        {"input": "AA=", "valid": False},
        {"input": "A", "valid": False},
        {"input": "AB", "valid": False, "note": "non-zero unused bits"},
        {"input": "AAF", "valid": False, "note": "non-zero unused bits"},
        {"input": "+/+/", "valid": False, "note": "standard alphabet"},
        {"input": "AA AA", "valid": False},
        {"input": "AA\nAA", "valid": False},
        {"input": "AA.A", "valid": False},
    ]
    for c in b64_cases:
        try:
            out = d.b64d(c["input"])
            assert c["valid"], c
            assert out.hex() == c["bytes"], c
        except ValueError:
            assert not c["valid"], c

    lp_cases = [
        {"name": "LP of label", "input_utf8": "DSSC/1 envelope", "encoded": hx(d.lp("DSSC/1 envelope"))},
        {"name": "LP of empty", "input_utf8": "", "encoded": hx(d.lp(""))},
        {"name": "LP of non-ASCII", "input_utf8": "سلام", "encoded": hx(d.lp("سلام"))},
    ]

    return {
        "description": "Known-answer tests for the primitives used by DSSC/1.",
        "hkdf_sha256": hkdf_cases,
        "aes_256_gcm": gcm_cases,
        "ecdh_p256": ecdh_cases,
        "ecdsa_p256_sha256_p1363": ecdsa_cases,
        "base64url": b64_cases,
        "length_prefix": lp_cases,
    }


# ---------------------------------------------------------------------------
# handshake.json
# ---------------------------------------------------------------------------

def gen_handshake() -> dict:
    req = handshake_request()
    resp, rec = d.server_handshake(dumps(req).encode(), server_ctx())
    keys = {}
    for direction in (d.C2S, d.S2C):
        for epoch in (0, 1, 2):
            keys[f"{direction}/{epoch}"] = hx(d.traffic_key(rec["master"], direction, epoch))
    client = d.client_handshake(dumps(resp).encode(), d.ClientHandshakeContext(
        server_id=SERVER_ID, client_id=CLIENT_ID, client_ephemeral=CLIENT_EPH, client_nonce=CLIENT_NONCE,
        pinned_keys={SIGNING_KEY_ID: d.public_raw(SIGNING)}, expected_subject=SUBJECT))
    assert client["master"] == rec["master"]
    assert client["transcript_hash"] == rec["transcript_hash"]
    th = rec["transcript_hash"]
    sh = d.subject_hash(SUBJECT)
    return {
        "description": "Complete deterministic handshake. Ephemeral keys, nonces and session_id are "
                       "fixed; implementations inject them through test-only hooks. The signature is "
                       "RFC 6979 deterministic; implementations that sign with random k produce a "
                       "different but equally valid signature and must compare by verification.",
        "inputs": {
            "server_id": SERVER_ID,
            "subject": SUBJECT,
            "client_ephemeral_private_key": hx(scalar("client-ephemeral")),
            "client_ephemeral_public_key": d.b64e(d.public_raw(CLIENT_EPH)),
            "client_nonce": d.b64e(CLIENT_NONCE),
            "client_id": CLIENT_ID,
            "server_ephemeral_private_key": hx(scalar("server-ephemeral")),
            "server_ephemeral_public_key": d.b64e(d.public_raw(SERVER_EPH)),
            "server_nonce": d.b64e(SERVER_NONCE),
            "server_signing_private_key": hx(scalar("server-signing")),
            "server_signing_public_key": d.b64e(d.public_raw(SIGNING)),
            "signing_key_id": SIGNING_KEY_ID,
            "session_id": SESSION_ID,
            "issued_at": ISSUED_AT,
            "expires_at": EXPIRES_AT,
            "rotation_interval": INTERVAL,
        },
        "handshake_request": req,
        "handshake_response": resp,
        "intermediate": {
            "subject_hash": hx(sh),
            "subject_hash_input": hx(d.lp(d.LABEL_SUBJECT) + d.lp(SUBJECT)),
            "anonymous_subject_hash": hx(d.subject_hash("")),
            "transcript_input": hx(d.transcript_input(
                version=1, suite=d.SUITE, server_id=SERVER_ID, client_id=CLIENT_ID,
                client_public_key=d.public_raw(CLIENT_EPH), client_nonce=CLIENT_NONCE,
                server_public_key=d.public_raw(SERVER_EPH), server_nonce=SERVER_NONCE,
                session_id=SESSION_ID, subject_hash=sh, issued_at=ISSUED_AT, expires_at=EXPIRES_AT,
                rotation_interval=INTERVAL, signing_key_id=SIGNING_KEY_ID)),
            "transcript_hash": hx(th),
            "signature_input": hx(d.signature_input(th)),
            "shared_secret": hx(rec["shared_secret"]),
            "master_salt": hx(CLIENT_NONCE + SERVER_NONCE),
            "master_info": hx(d.lp(d.LABEL_MASTER) + th),
            "master": hx(rec["master"]),
            "traffic_key_info_c2s_0": hx(d.lp(d.LABEL_TRAFFIC) + d.lp("c2s") + d.u32(0)),
        },
        "traffic_keys": keys,
        "epochs": {
            "max_epoch": d.max_epoch(ISSUED_AT, EXPIRES_AT, INTERVAL),
            "cases": [
                {"now": t, "epoch": d.epoch_at(t, ISSUED_AT, INTERVAL),
                 "sender_key_id": d.sender_epoch(t, ISSUED_AT, EXPIRES_AT, INTERVAL),
                 "acceptable_key_ids": [k for k in range(0, 5)
                                        if d.epoch_acceptable(k, t, ISSUED_AT, EXPIRES_AT, INTERVAL)]}
                for t in (ISSUED_AT - 5, ISSUED_AT, ISSUED_AT + 299, ISSUED_AT + 300,
                          ISSUED_AT + 600, ISSUED_AT + 899, ISSUED_AT + 1000)
            ],
        },
    }


# ---------------------------------------------------------------------------
# handshake_server.json / handshake_client.json
# ---------------------------------------------------------------------------

def gen_handshake_server() -> dict:
    cases = []

    def case(name, body, origin=ORIGIN, subject=SUBJECT, expect_error=None):
        raw = body if isinstance(body, str) else dumps(body)
        ctx = server_ctx(origin=origin, subject=subject)
        try:
            resp, rec = d.server_handshake(raw.encode(), ctx)
            assert expect_error is None, name
            expected = {"ok": True, "response": resp, "master": hx(rec["master"]),
                        "subject": rec["subject"], "client_id": rec["client_id"]}
        except d.DsscError as e:
            assert e.code == expect_error, (name, e.code)
            expected = {"ok": False, "error": e.code, "status": d.SERVER_ERROR_STATUS[e.code]}
        cases.append({"name": name, "origin": origin, "subject": subject, "request": raw,
                      "expected": expected})

    bad_point = bytearray(d.public_raw(CLIENT_EPH))
    bad_point[40] ^= 0x01
    compressed = bytes([0x02 + (d.public_raw(CLIENT_EPH)[-1] & 1)]) + d.public_raw(CLIENT_EPH)[1:33]
    base_raw = dumps(handshake_request())

    case("valid browser client", handshake_request())
    case("valid service client without origin", handshake_request("svc-ledger"), origin=None)
    case("unauthenticated allowed by registration", handshake_request("public-web"), subject=None)
    case("version written as 1.0", base_raw.replace('"version":1', '"version":1.0'))
    case("unsupported version", handshake_request(version=2), expect_error="DSSC_UNSUPPORTED_VERSION")
    case("unsupported version with unknown fields",
         {**handshake_request(version=2), "client_key_share": "x"}, expect_error="DSSC_UNSUPPORTED_VERSION")
    case("missing version", {k: v for k, v in handshake_request().items() if k != "version"},
         expect_error="DSSC_MALFORMED_REQUEST")
    case("unsupported suite", handshake_request(suite="X25519-HKDF-SHA256-A256GCM"),
         expect_error="DSSC_UNSUPPORTED_ALGORITHM")
    case("unknown client", handshake_request("unknown-client"), expect_error="DSSC_UNKNOWN_CLIENT")
    case("disabled client", handshake_request("disabled-client"), expect_error="DSSC_UNKNOWN_CLIENT")
    case("browser client without origin", handshake_request(), origin=None,
         expect_error="DSSC_ORIGIN_NOT_ALLOWED")
    case("origin not allowed", handshake_request(), origin="https://evil.example",
         expect_error="DSSC_ORIGIN_NOT_ALLOWED")
    case("origin differs only by port", handshake_request(), origin="https://app.example.com:8443",
         expect_error="DSSC_ORIGIN_NOT_ALLOWED")
    case("no authenticated subject", handshake_request(), subject=None, expect_error="DSSC_UNAUTHENTICATED")
    case("client public key not on curve", handshake_request(client_public_key=d.b64e(bytes(bad_point))),
         expect_error="DSSC_MALFORMED_REQUEST")
    case("compressed client public key", handshake_request(client_public_key=d.b64e(compressed)),
         expect_error="DSSC_MALFORMED_REQUEST")
    case("client nonce of 31 bytes", handshake_request(client_nonce=d.b64e(CLIENT_NONCE[:31])),
         expect_error="DSSC_MALFORMED_REQUEST")
    case("client id with invalid characters", handshake_request("web client"),
         expect_error="DSSC_MALFORMED_REQUEST")
    case("unknown field", {**handshake_request(), "debug": True}, expect_error="DSSC_MALFORMED_REQUEST")
    case("member name differs in case", base_raw.replace('"suite"', '"Suite"'),
         expect_error="DSSC_MALFORMED_REQUEST")
    case("missing field", {k: v for k, v in handshake_request().items() if k != "client_nonce"},
         expect_error="DSSC_MALFORMED_REQUEST")
    case("version as string", handshake_request(version="1"), expect_error="DSSC_MALFORMED_REQUEST")
    case("not a JSON object", "[1,2,3]", expect_error="DSSC_MALFORMED_REQUEST")
    case("body larger than 8 KiB", dumps({**handshake_request(), "pad": "x" * 9000}),
         expect_error="DSSC_PAYLOAD_TOO_LARGE")

    return {
        "description": "Server-side handshake request processing (section 8.3). Rate limiting is not "
                       "covered. Successful cases list the expected response; the signature must be "
                       "checked by verification with server_signing_public_key, not by equality.",
        "registry": REGISTRY,
        "server": {
            "server_id": SERVER_ID,
            "now": ISSUED_AT, "session_ttl": TTL, "rotation_interval": INTERVAL,
            "signing_key_id": SIGNING_KEY_ID,
            "server_signing_private_key": hx(scalar("server-signing")),
            "server_signing_public_key": d.b64e(d.public_raw(SIGNING)),
            "server_ephemeral_private_key": hx(scalar("server-ephemeral")),
            "server_nonce": d.b64e(SERVER_NONCE),
            "session_id": SESSION_ID,
        },
        "cases": cases,
    }


def signed_response(server_id=SERVER_ID, **overrides) -> dict:
    """Build a handshake response, re-signing after overrides unless `signature` is given."""
    data = {
        "version": 1, "suite": d.SUITE, "session_id": SESSION_ID,
        "server_public_key": d.b64e(d.public_raw(SERVER_EPH)), "server_nonce": d.b64e(SERVER_NONCE),
        "subject_hash": d.b64e(d.subject_hash(SUBJECT)),
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "rotation_interval": INTERVAL,
        "signing_key_id": SIGNING_KEY_ID,
    }
    sig_override = overrides.pop("signature", None)
    signer = overrides.pop("_signer", SIGNING)
    data.update(overrides)
    th = d.transcript_hash(
        version=1, suite=d.SUITE, server_id=server_id, client_id=CLIENT_ID,
        client_public_key=d.public_raw(CLIENT_EPH), client_nonce=CLIENT_NONCE,
        server_public_key=d.b64d(data["server_public_key"]), server_nonce=d.b64d(data["server_nonce"]),
        session_id=data["session_id"], subject_hash=d.b64d(data["subject_hash"]),
        issued_at=data["issued_at"], expires_at=data["expires_at"],
        rotation_interval=data["rotation_interval"], signing_key_id=data["signing_key_id"])
    data["signature"] = sig_override if sig_override is not None else d.b64e(
        d.sign_p1363(signer, d.signature_input(th)))
    return {"success": True, "data": data}


def gen_handshake_client() -> dict:
    cases = []
    pinned = {SIGNING_KEY_ID: d.public_raw(SIGNING), "srv-2026-09": d.public_raw(OTHER_SIGNING)}

    def case(name, body, expect_error=None, status=200, expected_subject=None):
        raw = body if isinstance(body, str) else dumps(body)
        ctx = d.ClientHandshakeContext(server_id=SERVER_ID, client_id=CLIENT_ID, client_ephemeral=CLIENT_EPH,
                                       client_nonce=CLIENT_NONCE, pinned_keys=pinned, status=status,
                                       expected_subject=expected_subject)
        try:
            res = d.client_handshake(raw.encode(), ctx)
            assert expect_error is None, name
            expected = {"ok": True, "master": hx(res["master"]), "transcript_hash": hx(res["transcript_hash"]),
                        "subject_hash": d.b64e(res["subject_hash"])}
        except d.DsscError as e:
            assert e.code == expect_error, (name, e.code)
            expected = {"ok": False, "error": e.code}
        cases.append({"name": name, "status": status, "expected_subject": expected_subject,
                      "response": raw, "expected": expected})

    valid = signed_response()
    sig = d.b64d(valid["data"]["signature"])
    flipped = bytearray(sig)
    flipped[5] ^= 0x01
    bad_point = bytearray(d.public_raw(SERVER_EPH))
    bad_point[40] ^= 0x01

    case("valid response", valid)
    case("valid response, expected subject matches", valid, expected_subject=SUBJECT)
    case("expected subject differs", valid, expected_subject="user-2002", expect_error="DSSC_SUBJECT_MISMATCH")
    case("signed for a different server_id", signed_response(server_id="https://other.example.com"),
         expect_error="DSSC_SIGNATURE_INVALID")
    case("subject_hash replaced after signing",
         {"success": True, "data": {**valid["data"], "subject_hash": d.b64e(d.subject_hash("user-2002"))}},
         expect_error="DSSC_SIGNATURE_INVALID")
    case("signature modified", signed_response(signature=d.b64e(bytes(flipped))),
         expect_error="DSSC_SIGNATURE_INVALID")
    case("signed by a different pinned key", signed_response(_signer=OTHER_SIGNING),
         expect_error="DSSC_SIGNATURE_INVALID")
    case("session_id changed after signing",
         {"success": True, "data": {**valid["data"], "session_id": OTHER_SESSION_ID}},
         expect_error="DSSC_SIGNATURE_INVALID")
    case("expires_at extended after signing",
         {"success": True, "data": {**valid["data"], "expires_at": EXPIRES_AT + 60}},
         expect_error="DSSC_SIGNATURE_INVALID")
    case("server public key replaced after signing",
         {"success": True, "data": {**valid["data"],
                                    "server_public_key": d.b64e(d.public_raw(OTHER_SIGNING))}},
         expect_error="DSSC_SIGNATURE_INVALID")
    case("unknown signing key id", signed_response(signing_key_id="srv-unknown"),
         expect_error="DSSC_UNKNOWN_SIGNING_KEY")
    case("63-byte signature", signed_response(signature=d.b64e(sig[:63])), expect_error="DSSC_SIGNATURE_INVALID")
    case("version mismatch", signed_response(version=2), expect_error="DSSC_PROTOCOL_ERROR")
    case("suite mismatch", signed_response(suite="P256-HKDF-SHA256-A128GCM"), expect_error="DSSC_PROTOCOL_ERROR")
    case("lifetime above 24 hours", signed_response(expires_at=ISSUED_AT + 86401),
         expect_error="DSSC_PROTOCOL_ERROR")
    case("issued_at equals expires_at", signed_response(expires_at=ISSUED_AT), expect_error="DSSC_PROTOCOL_ERROR")
    case("rotation interval zero", signed_response(rotation_interval=0), expect_error="DSSC_PROTOCOL_ERROR")
    case("rotation interval longer than lifetime", signed_response(rotation_interval=TTL + 1),
         expect_error="DSSC_PROTOCOL_ERROR")
    case("server public key not on curve (correctly signed)",
         signed_response(server_public_key=d.b64e(bytes(bad_point))), expect_error="DSSC_PROTOCOL_ERROR")
    case("malformed session id", signed_response(session_id="short"), expect_error="DSSC_PROTOCOL_ERROR")
    case("subject_hash of 31 bytes", signed_response(subject_hash=d.b64e(bytes(31))),
         expect_error="DSSC_PROTOCOL_ERROR")
    case("unknown field", {"success": True, "data": {**valid["data"], "extra": 1}},
         expect_error="DSSC_PROTOCOL_ERROR")
    case("success response with HTTP 201", valid, status=201, expect_error="DSSC_PROTOCOL_ERROR")
    case("protocol error with matching status",
         {"success": False, "error": {"code": "DSSC_UNAUTHENTICATED", "message": "Authentication required."}},
         status=401, expect_error="DSSC_UNAUTHENTICATED")
    case("protocol error with mismatched status",
         {"success": False, "error": {"code": "DSSC_UNAUTHENTICATED", "message": "Authentication required."}},
         status=200, expect_error="DSSC_PROTOCOL_ERROR")
    case("protocol error with unknown code",
         {"success": False, "error": {"code": "SOMETHING_ELSE", "message": "x"}}, status=400,
         expect_error="DSSC_PROTOCOL_ERROR")
    case("not JSON", "<html>bad gateway</html>", status=502, expect_error="DSSC_PROTOCOL_ERROR")

    return {
        "description": "Client-side handshake response processing (section 8.7). The client sent "
                       "handshake.json#handshake_request using the fixed ephemeral key and nonce, and "
                       "is configured with server_id. `status` is the HTTP status of the response; "
                       "`expected_subject`, when not null, is the subject the application expects.",
        "client": {
            "server_id": SERVER_ID,
            "client_id": CLIENT_ID,
            "client_ephemeral_private_key": hx(scalar("client-ephemeral")),
            "client_nonce": d.b64e(CLIENT_NONCE),
            "pinned_keys": {k: d.b64e(v) for k, v in pinned.items()},
        },
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# envelopes.json — deterministic sealing
# ---------------------------------------------------------------------------

def seal_case(name, *, direction, key_id, request_label, timestamp, method, target, status,
              content_type, plaintext: bytes, transport="body"):
    nonce = fixed(f"nonce:{name}", 12)
    request_id = d.b64e(fixed(f"request-id:{request_label}", 16))
    env, aad = d.seal(master=MASTER, server_id=SERVER_ID, session_id=SESSION_ID, key_id=key_id,
                      direction=direction, request_id=request_id, timestamp=timestamp, method=method,
                      target=target, status=status, content_type=content_type, nonce=nonce,
                      plaintext=plaintext)
    out = {
        "name": name,
        "direction": direction,
        "key_id": key_id,
        "traffic_key": hx(d.traffic_key(MASTER, direction, key_id)),
        "server_id": SERVER_ID,
        "session_id": SESSION_ID,
        "request_id": request_id,
        "timestamp": timestamp,
        "method": method,
        "target": target,
        "status": status,
        "content_type": content_type,
        "nonce": d.b64e(nonce),
        "plaintext": hx(plaintext),
        "aad": hx(aad),
        "envelope": env,
    }
    if transport == "header":
        out["dssc_envelope_header"] = d.b64e(dumps(env).encode())
    elif direction == d.S2C:
        out["http_body"] = dumps({"success": True, "data": env})
    else:
        out["http_body"] = dumps(env)
    return out


def gen_envelopes() -> dict:
    t0 = ISSUED_AT + 42
    cases = [
        seal_case("response json", direction=d.S2C, key_id=0, request_label="r1", timestamp=t0,
                  method="GET", target="/api/v1/accounts", status=200, content_type="application/json",
                  plaintext=b'{"accounts":[{"id":"ACC-1001","balance":"1520.75","currency":"EUR"}]}'),
        seal_case("request json body with query", direction=d.C2S, key_id=1, request_label="r2",
                  timestamp=ISSUED_AT + 310, method="POST", target="/api/v1/transfers?dry_run=true",
                  status=0, content_type="application/json",
                  plaintext=b'{"from":"ACC-1001","to":"ACC-2002","amount":"10.00"}'),
        seal_case("request without body (header form)", direction=d.C2S, key_id=0, request_label="r3",
                  timestamp=t0, method="GET", target="/api/v1/accounts?page=2&size=50", status=0,
                  content_type="", plaintext=b"", transport="header"),
        seal_case("response unicode error 404", direction=d.S2C, key_id=0, request_label="r4", timestamp=t0,
                  method="GET", target="/api/v1/accounts/ACC-9", status=404,
                  content_type="application/json; charset=utf-8",
                  plaintext='{"error":"حساب پیدا نشد","code":"NOT_FOUND"}'.encode()),
        seal_case("response empty body 204 (header form)", direction=d.S2C, key_id=2, request_label="r5",
                  timestamp=ISSUED_AT + 610, method="DELETE", target="/api/v1/payees/7",
                  status=204, content_type="", plaintext=b"", transport="header"),
        seal_case("response to HEAD (header form)", direction=d.S2C, key_id=0, request_label="r8",
                  timestamp=t0, method="HEAD", target="/api/v1/accounts", status=200, content_type="",
                  plaintext=b"", transport="header"),
        seal_case("response binary 1000 bytes", direction=d.S2C, key_id=0, request_label="r6", timestamp=t0,
                  method="GET", target="/api/v1/statements/2026-11.pdf", status=200,
                  content_type="application/octet-stream", plaintext=fixed("binary-payload", 1000)),
        seal_case("request percent-encoded target", direction=d.C2S, key_id=0, request_label="r7",
                  timestamp=t0, method="PUT", target="/api/v1/payees/%D8%B9%D9%84%DB%8C?note=a%20b",
                  status=0, content_type="application/json", plaintext=b'{"name":"Ali"}'),
        seal_case("session close request (header form)", direction=d.C2S, key_id=0, request_label="r9",
                  timestamp=t0, method="POST", target="/dssc/v1/session/close", status=0,
                  content_type="", plaintext=b"", transport="header"),
        seal_case("session close response", direction=d.S2C, key_id=0, request_label="r9",
                  timestamp=t0, method="POST", target="/dssc/v1/session/close", status=200,
                  content_type="application/json", plaintext=b'{"closed":true}'),
    ]
    return {
        "description": "Deterministic envelope sealing (sections 11-13). Nonces and request ids are "
                       "fixed. The session is the one from handshake.json. http_body and "
                       "dssc_envelope_header show one valid compact serialization; harnesses compare "
                       "parsed fields, not serialized bytes.",
        "session": {"server_id": SERVER_ID, "session_id": SESSION_ID, "master": hx(MASTER),
                    "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "rotation_interval": INTERVAL},
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# receive.json and http.json — validation, positive and negative
# ---------------------------------------------------------------------------

T0 = ISSUED_AT + 42
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


class _Delete:
    pass


_DELETE = _Delete()


def session_json(session_id=SESSION_ID, revoked=False, message_count=0, expires_at=EXPIRES_AT):
    return {"session_id": session_id, "master": hx(MASTER), "issued_at": ISSUED_AT,
            "expires_at": expires_at, "rotation_interval": INTERVAL, "revoked": revoked,
            "message_count": message_count}


def build_ctx(c: dict) -> d.ReceiveContext:
    sessions = {}
    for s in c["sessions"]:
        sessions[s["session_id"]] = d.Session(
            session_id=s["session_id"], master=bytes.fromhex(s["master"]), issued_at=s["issued_at"],
            expires_at=s["expires_at"], rotation_interval=s["rotation_interval"],
            revoked=s["revoked"], message_count=s["message_count"])
    ctx = d.ReceiveContext(
        receiver=c["receiver"], server_id=c["server_id"], now=c["now"], replay_window=c["replay_window"],
        max_plaintext=c["max_plaintext"], method=c.get("method", ""), target=c.get("target", ""),
        max_messages=c["max_messages"])
    if c["receiver"] == "server":
        ctx.sessions = sessions
        ctx.seen_request_ids = {tuple(x) for x in c["seen_request_ids"]}
    else:
        ctx.session = next(iter(sessions.values()))
        ctx.status = c.get("status", 0)
        ctx.request_id = c["request_id"]
        ctx.seen_nonces = {(x[0], x[1]) for x in c["seen_nonces"]}
    return ctx


def server_context(now=T0, method="POST", target="/api/v1/transfers", sessions=None, seen=None,
                   max_plaintext=1048576, max_messages=1000000, server_id=SERVER_ID, http=False):
    c = {"receiver": "server", "server_id": server_id, "now": now, "replay_window": 60,
         "max_plaintext": max_plaintext, "max_messages": max_messages,
         "sessions": sessions if sessions is not None else [session_json()],
         "seen_request_ids": seen or []}
    if not http:
        c["method"], c["target"] = method, target
    return c


def client_context(request_id, now=T0, method="GET", target="/api/v1/accounts", status=200,
                   sessions=None, seen=None, max_plaintext=1048576, http=False):
    c = {"receiver": "client", "server_id": SERVER_ID, "now": now, "replay_window": 60,
         "max_plaintext": max_plaintext, "max_messages": 1000000, "method": method, "target": target,
         "request_id": request_id, "sessions": sessions or [session_json()], "seen_nonces": seen or []}
    if not http:
        c["status"] = status
    return c


def seal_env(name="req", *, key_id=0, timestamp=T0, method="POST", target="/api/v1/transfers",
             content_type="application/json", plaintext=b'{"amount":"10.00"}', session_id=SESSION_ID,
             direction=d.C2S, status=0, request_label=None, server_id=SERVER_ID):
    request_id = d.b64e(fixed(f"request-id:{request_label or name}", 16))
    env, _ = d.seal(master=MASTER, server_id=server_id, session_id=session_id, key_id=key_id,
                    direction=direction, request_id=request_id, timestamp=timestamp, method=method,
                    target=target, status=status, content_type=content_type,
                    nonce=fixed(f"nonce:{name}", 12), plaintext=plaintext)
    return env


def mutate(env, **changes):
    e = copy.deepcopy(env)
    for k, v in changes.items():
        if v is _DELETE:
            del e[k]
        else:
            e[k] = v
    return e


def flip(b64: str, index: int) -> str:
    raw = bytearray(d.b64d(b64))
    raw[index] ^= 0x01
    return d.b64e(bytes(raw))


def hdr(env) -> str:
    return d.b64e(dumps(env).encode())


def gen_receive() -> dict:
    cases = []

    def add(name, context, raw: str, expect_error=None, transport="body"):
        ctx = build_ctx(context)
        try:
            pt, ct = d.receive(raw.encode(), ctx, transport)
            assert expect_error is None, (name, "unexpected success")
            expected = {"ok": True, "plaintext": hx(pt), "content_type": ct}
        except d.DsscError as e:
            assert e.code == expect_error, (name, e.code, expect_error)
            expected = {"ok": False, "error": e.code}
        cases.append({"name": name, "transport": transport, "context": context, "input": raw,
                      "expected": expected})

    base = seal_env("base")
    base_raw = dumps(base)

    # ---- server, positive
    add("server: valid request body", server_context(), base_raw)
    hdr_env = seal_env("hdr", method="GET", target="/api/v1/accounts?page=2", content_type="", plaintext=b"")
    add("server: valid header-form request", server_context(method="GET", target="/api/v1/accounts?page=2"),
        hdr(hdr_env), transport="header")
    add("server: previous epoch accepted at epoch boundary",
        server_context(now=ISSUED_AT + 305), dumps(seal_env("prev-epoch", key_id=0, timestamp=ISSUED_AT + 300)))
    add("server: next epoch accepted (client clock slightly ahead)",
        server_context(now=ISSUED_AT + 298), dumps(seal_env("next-epoch", key_id=1, timestamp=ISSUED_AT + 300)))
    add("server: timestamp exactly at window edge", server_context(now=T0 + 60), dumps(seal_env("edge")))
    add("server: other session in store does not interfere",
        server_context(sessions=[session_json(OTHER_SESSION_ID), session_json()]), base_raw)
    add("server: integers written as 1.0, 1e0 and -0",
        server_context(), base_raw.replace('"version":1', '"version":1e0').replace('"key_id":0', '"key_id":-0')
        .replace(f'"timestamp":{T0}', f'"timestamp":{T0}.0'))

    # ---- server, AEAD failures
    add("server: ciphertext modified", server_context(),
        dumps(mutate(base, ciphertext=flip(base["ciphertext"], 0))), "DSSC_DECRYPTION_FAILED")
    add("server: tag modified", server_context(),
        dumps(mutate(base, ciphertext=flip(base["ciphertext"], len(d.b64d(base["ciphertext"])) - 1))),
        "DSSC_DECRYPTION_FAILED")
    add("server: ciphertext truncated by one byte", server_context(),
        dumps(mutate(base, ciphertext=d.b64e(d.b64d(base["ciphertext"])[:-1]))), "DSSC_DECRYPTION_FAILED")
    add("server: different nonce", server_context(),
        dumps(mutate(base, nonce=flip(base["nonce"], 3))), "DSSC_DECRYPTION_FAILED")
    add("server: method differs from AAD", server_context(method="PUT"), base_raw, "DSSC_DECRYPTION_FAILED")
    add("server: target differs from AAD", server_context(target="/api/v1/transfers?admin=1"), base_raw,
        "DSSC_DECRYPTION_FAILED")
    add("server: different server_id (envelope replayed to another deployment)",
        server_context(server_id="https://other.example.com"), base_raw, "DSSC_DECRYPTION_FAILED")
    add("server: content_type modified", server_context(),
        dumps(mutate(base, content_type="text/plain")), "DSSC_DECRYPTION_FAILED")
    add("server: timestamp modified within window", server_context(),
        dumps(mutate(base, timestamp=T0 + 1)), "DSSC_DECRYPTION_FAILED")
    add("server: request_id modified", server_context(),
        dumps(mutate(base, request_id=d.b64e(fixed("request-id:other", 16)))), "DSSC_DECRYPTION_FAILED")
    add("server: key_id modified within window", server_context(),
        dumps(mutate(base, key_id=1)), "DSSC_DECRYPTION_FAILED")
    add("server: session_id swapped to another valid session",
        server_context(sessions=[session_json(), session_json(OTHER_SESSION_ID)]),
        dumps(mutate(base, session_id=OTHER_SESSION_ID)), "DSSC_DECRYPTION_FAILED")
    add("server: response envelope reflected as request (direction confusion)", server_context(),
        dumps(seal_env("reflect", direction=d.S2C)), "DSSC_DECRYPTION_FAILED")

    # ---- server, structure
    add("server: unsupported version", server_context(), dumps(mutate(base, version=2)),
        "DSSC_UNSUPPORTED_VERSION")
    add("server: unsupported version with unknown fields", server_context(),
        dumps({**mutate(base, version=2), "aad_ext": "x"}), "DSSC_UNSUPPORTED_VERSION")
    add("server: missing version", server_context(), dumps(mutate(base, version=_DELETE)),
        "DSSC_MALFORMED_REQUEST")
    add("server: unsupported algorithm", server_context(), dumps(mutate(base, algorithm="A128GCM")),
        "DSSC_UNSUPPORTED_ALGORITHM")
    add("server: algorithm none", server_context(), dumps(mutate(base, algorithm="none")),
        "DSSC_UNSUPPORTED_ALGORITHM")
    add("server: encrypted false", server_context(), dumps(mutate(base, encrypted=False)),
        "DSSC_MALFORMED_REQUEST")
    add("server: unknown field", server_context(), dumps({**base, "alg": "none"}), "DSSC_MALFORMED_REQUEST")
    add("server: missing nonce", server_context(), dumps(mutate(base, nonce=_DELETE)), "DSSC_MALFORMED_REQUEST")
    add("server: key_id as string", server_context(), dumps(mutate(base, key_id="0")), "DSSC_MALFORMED_REQUEST")
    add("server: version as boolean", server_context(), dumps(mutate(base, version=True)),
        "DSSC_MALFORMED_REQUEST")
    add("server: timestamp with fraction", server_context(),
        base_raw.replace(f'"timestamp":{T0}', f'"timestamp":{T0}.5'), "DSSC_MALFORMED_REQUEST")
    add("server: key_id 1e400 (not finite)", server_context(),
        base_raw.replace('"key_id":0', '"key_id":1e400'), "DSSC_MALFORMED_REQUEST")
    add("server: negative key_id", server_context(), dumps(mutate(base, key_id=-1)), "DSSC_MALFORMED_REQUEST")
    add("server: key_id above 2^32-1", server_context(), dumps(mutate(base, key_id=4294967296)),
        "DSSC_MALFORMED_REQUEST")
    add("server: padded base64 nonce", server_context(), dumps(mutate(base, nonce=base["nonce"] + "==")),
        "DSSC_MALFORMED_REQUEST")
    add("server: standard base64 alphabet in ciphertext", server_context(),
        dumps(mutate(base, ciphertext="+/" + base["ciphertext"][2:])), "DSSC_MALFORMED_REQUEST")
    add("server: nonce of 8 bytes", server_context(), dumps(mutate(base, nonce=d.b64e(b"\x00" * 8))),
        "DSSC_MALFORMED_REQUEST")
    rid = base["request_id"]
    # 16 bytes leave 4 unused bits in the last character; +1 sets one of them.
    noncanon = rid[:-1] + ALPHABET[(ALPHABET.index(rid[-1]) + 1) % 64]
    add("server: non-canonical request_id (unused bits set)", server_context(),
        dumps(mutate(base, request_id=noncanon)), "DSSC_MALFORMED_REQUEST")
    add("server: malformed session_id", server_context(), dumps(mutate(base, session_id="sess_123456")),
        "DSSC_MALFORMED_REQUEST")
    add("server: ciphertext shorter than tag", server_context(),
        dumps(mutate(base, ciphertext=d.b64e(b"\x00" * 15))), "DSSC_MALFORMED_REQUEST")
    add("server: content_type with control character", server_context(),
        dumps(mutate(base, content_type="application/json\r\nX-Injected: 1")), "DSSC_MALFORMED_REQUEST")
    add("server: body is a JSON array", server_context(), "[]", "DSSC_MALFORMED_REQUEST")
    add("server: body is not JSON", server_context(), "encrypted=true", "DSSC_MALFORMED_REQUEST")
    add("server: duplicate member, last occurrence valid (last wins)", server_context(),
        base_raw.replace('"key_id":0,', '"key_id":"x","key_id":0,'))
    add("server: duplicate member, last occurrence tampered (last wins)", server_context(),
        base_raw[:-1] + ',"ciphertext":"' + flip(base["ciphertext"], 0) + '"}', "DSSC_DECRYPTION_FAILED")
    add("server: member name differs in case", server_context(),
        base_raw.replace('"nonce"', '"Nonce"'), "DSSC_MALFORMED_REQUEST")
    add("server: extra member differing only in case", server_context(),
        base_raw[:-1] + ',"Version":2}', "DSSC_MALFORMED_REQUEST")

    # ---- server, session state and replay
    add("server: unknown session", server_context(sessions=[session_json(OTHER_SESSION_ID)]), base_raw,
        "DSSC_SESSION_INVALID")
    add("server: revoked session", server_context(sessions=[session_json(revoked=True)]), base_raw,
        "DSSC_SESSION_INVALID")
    add("server: expired session", server_context(now=EXPIRES_AT),
        dumps(seal_env("expired", key_id=2, timestamp=EXPIRES_AT)), "DSSC_SESSION_EXPIRED")
    add("server: key_id two epochs old", server_context(now=ISSUED_AT + 620),
        dumps(seal_env("old-epoch", key_id=0, timestamp=ISSUED_AT + 620)), "DSSC_INVALID_KEY_ID")
    add("server: key_id beyond max epoch", server_context(now=ISSUED_AT + 650),
        dumps(seal_env("beyond", key_id=3, timestamp=ISSUED_AT + 650)), "DSSC_INVALID_KEY_ID")
    add("server: stale timestamp (61 s old)", server_context(now=T0 + 61), base_raw, "DSSC_STALE_REQUEST")
    add("server: timestamp 61 s in the future", server_context(),
        dumps(seal_env("future", timestamp=T0 + 61)), "DSSC_STALE_REQUEST")
    add("server: replayed request_id", server_context(seen=[[SESSION_ID, base["request_id"]]]), base_raw,
        "DSSC_REPLAY_DETECTED")
    add("server: same request_id in a different session is not a replay",
        server_context(seen=[[OTHER_SESSION_ID, base["request_id"]]]), base_raw)
    add("server: session message cap reached",
        server_context(sessions=[session_json(message_count=1000)], max_messages=1000), base_raw,
        "DSSC_RATE_LIMITED")

    # ---- server, size limits
    add("server: body above size limit", server_context(max_plaintext=1024),
        dumps(seal_env("big", plaintext=fixed("big", 3000))), "DSSC_PAYLOAD_TOO_LARGE")
    add("server: ciphertext above plaintext limit", server_context(max_plaintext=1024),
        dumps(seal_env("medium", plaintext=fixed("medium", 1500))), "DSSC_PAYLOAD_TOO_LARGE")
    add("server: plaintext exactly at limit", server_context(max_plaintext=1024),
        dumps(seal_env("exact", plaintext=fixed("exact", 1024))))
    add("server: header above 2048 bytes", server_context(), "A" * 2049, "DSSC_PAYLOAD_TOO_LARGE",
        transport="header")
    add("server: header not base64url", server_context(method="GET", target="/api/v1/accounts?page=2"),
        "eyJ.bad", "DSSC_MALFORMED_REQUEST", transport="header")
    add("server: header with padding", server_context(method="GET", target="/api/v1/accounts?page=2"),
        _padded(hdr(hdr_env)), "DSSC_MALFORMED_REQUEST", transport="header")

    # ---- client
    def resp(name, *, key_id=0, timestamp=T0, status=200, target="/api/v1/accounts", method="GET",
             plaintext=b'{"accounts":[]}', content_type="application/json", request_label="client",
             session_id=SESSION_ID, direction=d.S2C):
        return seal_env(name, key_id=key_id, timestamp=timestamp, method=method, target=target,
                        content_type=content_type, plaintext=plaintext, session_id=session_id,
                        direction=direction, status=status, request_label=request_label)

    crid = d.b64e(fixed("request-id:client", 16))
    good = resp("client-good")
    good_raw = dumps({"success": True, "data": good})
    add("client: valid response", client_context(crid), good_raw)
    add("client: valid error response 422 is still encrypted", client_context(crid, status=422),
        dumps({"success": True, "data": resp("client-422", status=422, plaintext=b'{"error":"invalid amount"}')}))
    late = resp("client-late", key_id=2, timestamp=EXPIRES_AT - 1)
    add("client: response sealed just before expiry, received just after",
        client_context(crid, now=EXPIRES_AT + 10), dumps({"success": True, "data": late}))
    add("client: HTTP status differs from AAD", client_context(crid, status=500), good_raw,
        "DSSC_DECRYPTION_FAILED")
    add("client: response for another request", client_context(d.b64e(fixed("request-id:x", 16))), good_raw,
        "DSSC_RESPONSE_MISMATCH")
    add("client: response for another session", client_context(crid),
        dumps({"success": True, "data": resp("client-other-session", session_id=OTHER_SESSION_ID)}),
        "DSSC_RESPONSE_MISMATCH")
    add("client: request envelope reflected as response (direction confusion)", client_context(crid),
        dumps({"success": True, "data": resp("client-reflect", direction=d.C2S, status=0)}),
        "DSSC_DECRYPTION_FAILED")
    add("client: response bound to a different target", client_context(crid, target="/api/v1/admin"),
        good_raw, "DSSC_DECRYPTION_FAILED")
    add("client: nonce already seen", client_context(crid, seen=[[0, good["nonce"]]]), good_raw,
        "DSSC_REPLAY_DETECTED")
    add("client: stale response", client_context(crid, now=T0 + 61), good_raw, "DSSC_RESPONSE_STALE")
    add("client: session expired longer than the window", client_context(crid, now=EXPIRES_AT + 60),
        dumps({"success": True, "data": late}), "DSSC_RESPONSE_STALE")
    add("client: key_id outside window", client_context(crid, now=ISSUED_AT + 620),
        dumps({"success": True, "data": resp("client-old-key", key_id=0, timestamp=ISSUED_AT + 620)}),
        "DSSC_RESPONSE_STALE")
    add("client: unsupported envelope version", client_context(crid),
        dumps({"success": True, "data": mutate(good, version=2)}), "DSSC_PROTOCOL_ERROR")
    add("client: unencrypted application data", client_context(crid), '{"accounts":[]}', "DSSC_PROTOCOL_ERROR")
    add("client: success true without data", client_context(crid), '{"success":true}', "DSSC_PROTOCOL_ERROR")
    expired_err = dumps({"success": False, "error": {"code": "DSSC_SESSION_EXPIRED",
                                                     "message": "The secure session has expired."}})
    add("client: protocol error from server", client_context(crid, status=401), expired_err,
        "DSSC_SESSION_EXPIRED")
    add("client: protocol error with mismatched HTTP status", client_context(crid, status=200), expired_err,
        "DSSC_PROTOCOL_ERROR")
    add("client: protocol error with unknown code", client_context(crid, status=400),
        dumps({"success": False, "error": {"code": "E_FAIL", "message": "x"}}), "DSSC_PROTOCOL_ERROR")
    add("client: protocol error with extra field", client_context(crid, status=401),
        dumps({"success": False, "error": {"code": "DSSC_SESSION_EXPIRED", "message": "x", "detail": "y"}}),
        "DSSC_PROTOCOL_ERROR")
    add("client: tag modified", client_context(crid),
        dumps({"success": True, "data": mutate(good, ciphertext=flip(good["ciphertext"], 20))}),
        "DSSC_DECRYPTION_FAILED")
    add("client: ciphertext above plaintext limit", client_context(crid, max_plaintext=1024),
        dumps({"success": True, "data": resp("client-medium", plaintext=fixed("cm", 1500))}),
        "DSSC_PAYLOAD_TOO_LARGE")
    e204 = resp("client-204", status=204, method="DELETE", target="/api/v1/payees/7", plaintext=b"",
                content_type="")
    ctx204 = dict(status=204, method="DELETE", target="/api/v1/payees/7")
    add("client: header-form response to 204", client_context(crid, **ctx204), hdr(e204), transport="header")
    add("client: header-form response with status changed to 205",
        client_context(crid, **{**ctx204, "status": 205}), hdr(e204), "DSSC_DECRYPTION_FAILED",
        transport="header")
    add("client: header form containing a wrapper instead of an envelope", client_context(crid, **ctx204),
        d.b64e(dumps({"success": True, "data": e204}).encode()), "DSSC_PROTOCOL_ERROR", transport="header")
    add("client: header form not base64url", client_context(crid, **ctx204), "not base64!",
        "DSSC_PROTOCOL_ERROR", transport="header")
    add("client: header above 2048 bytes", client_context(crid, **ctx204), "A" * 2049,
        "DSSC_PAYLOAD_TOO_LARGE", transport="header")

    return {
        "description": "Receiver validation (section 16, steps 1-16). Each case gives the receiver "
                       "context, the raw input (HTTP body, or DSSC-Envelope header value for "
                       "transport=header) and the expected outcome. Implementations must reproduce "
                       "the exact error code.",
        "cases": cases,
    }


def gen_http() -> dict:
    """HTTP binding: request form selection (13.1), response form (13.2), retry rules (17.3)."""
    server_cases, client_cases = [], []

    def srv(name, method, target, headers, body="", expect_error=None, context=None):
        context = context or server_context(http=True)
        ctx = build_ctx(context)
        try:
            pt, ct = d.server_receive_http(method, target, headers, body.encode(), ctx)
            assert expect_error is None, (name, "unexpected success")
            expected = {"ok": True, "plaintext": hx(pt), "content_type": ct}
        except d.DsscError as e:
            assert e.code == expect_error, (name, e.code, expect_error)
            expected = {"ok": False, "error": e.code}
        server_cases.append({"name": name, "context": context,
                             "request": {"method": method, "target": target, "headers": headers, "body": body},
                             "expected": expected})

    env = seal_env("http-post")
    env_raw = dumps(env)
    get_env = seal_env("http-get", method="GET", target="/api/v1/accounts", content_type="", plaintext=b"")
    CT = ["Content-Type", "application/vnd.dssc.envelope+json"]

    srv("body form", "POST", "/api/v1/transfers", [CT], env_raw)
    srv("body form, media type with parameter", "POST", "/api/v1/transfers",
        [["Content-Type", "application/vnd.dssc.envelope+json; charset=utf-8"]], env_raw)
    srv("body form, media type in mixed case", "POST", "/api/v1/transfers",
        [["content-type", "Application/Vnd.DSSC.Envelope+JSON"]], env_raw)
    srv("header form", "GET", "/api/v1/accounts", [["DSSC-Envelope", hdr(get_env)]])
    srv("header form with Content-Length 0", "GET", "/api/v1/accounts",
        [["DSSC-Envelope", hdr(get_env)], ["Content-Length", "0"]])
    srv("empty query: trailing ? removed", "GET", "/api/v1/accounts?", [["DSSC-Envelope", hdr(get_env)]])
    srv("no envelope", "GET", "/api/v1/accounts", [["Accept", "application/json"]],
        expect_error="DSSC_SESSION_REQUIRED")
    srv("envelope body with Content-Type application/json", "POST", "/api/v1/transfers",
        [["Content-Type", "application/json"]], env_raw, expect_error="DSSC_SESSION_REQUIRED")
    srv("both forms", "POST", "/api/v1/transfers", [CT, ["DSSC-Envelope", hdr(get_env)]], env_raw,
        expect_error="DSSC_MALFORMED_REQUEST")
    srv("two DSSC-Envelope headers", "GET", "/api/v1/accounts",
        [["DSSC-Envelope", hdr(get_env)], ["DSSC-Envelope", hdr(get_env)]], expect_error="DSSC_MALFORMED_REQUEST")
    srv("header form with a body", "GET", "/api/v1/accounts",
        [["DSSC-Envelope", hdr(get_env)], ["Content-Type", "application/x-www-form-urlencoded"],
         ["Content-Length", "11"]], "amount=9999", expect_error="DSSC_MALFORMED_REQUEST")
    srv("header form with Transfer-Encoding", "GET", "/api/v1/accounts",
        [["DSSC-Envelope", hdr(get_env)], ["Transfer-Encoding", "chunked"]], expect_error="DSSC_MALFORMED_REQUEST")
    srv("method override header", "POST", "/api/v1/transfers", [CT, ["X-HTTP-Method-Override", "DELETE"]],
        env_raw, expect_error="DSSC_MALFORMED_REQUEST")
    srv("method override header (X-Method-Override)", "POST", "/api/v1/transfers",
        [CT, ["x-method-override", "PUT"]], env_raw, expect_error="DSSC_MALFORMED_REQUEST")
    patch_env = seal_env("http-patch", method="PATCH", target="/api/v1/payees/7")
    srv("method sent in lower case does not match upper-case AAD", "patch", "/api/v1/payees/7", [CT],
        dumps(patch_env), expect_error="DSSC_DECRYPTION_FAILED")
    close_env = seal_env("http-close", method="POST", target="/dssc/v1/session/close", content_type="",
                         plaintext=b"")
    srv("session close request (POST, header form)", "POST", "/dssc/v1/session/close",
        [["DSSC-Envelope", hdr(close_env)], ["Content-Length", "0"]])

    def cli(name, method, target, status, headers, body="", expect_error=None, auto_retry=None):
        context = client_context(d.b64e(fixed("request-id:http-client", 16)), method=method, target=target,
                                 http=True)
        ctx = build_ctx(context)
        try:
            pt, ct = d.client_receive_http(method, status, headers, body.encode(), ctx)
            assert expect_error is None, (name, "unexpected success")
            expected = {"ok": True, "plaintext": hx(pt), "content_type": ct}
        except d.DsscError as e:
            assert e.code == expect_error, (name, e.code, expect_error)
            expected = {"ok": False, "error": e.code,
                        "auto_retry": d.may_retry_automatically(method, e.code, e.code in d.SERVER_ERROR_STATUS
                                                                and body.startswith('{"success":false'))}
            if auto_retry is not None:
                assert expected["auto_retry"] == auto_retry, name
        client_cases.append({"name": name, "context": context,
                             "response": {"request_method": method, "status": status, "headers": headers,
                                          "body": body},
                             "expected": expected})

    def r(name, method, target, status, plaintext=b'{"ok":true}', content_type="application/json"):
        return seal_env(name, method=method, target=target, status=status, plaintext=plaintext,
                        content_type=content_type, direction=d.S2C, request_label="http-client")

    ok = r("hc-200", "GET", "/api/v1/accounts", 200)
    ENV_CT = ["Content-Type", "application/vnd.dssc.envelope+json"]
    cli("200 body form", "GET", "/api/v1/accounts", 200, [ENV_CT], dumps({"success": True, "data": ok}))
    e204 = r("hc-204", "DELETE", "/api/v1/payees/7", 204, b"", "")
    cli("204 header form", "DELETE", "/api/v1/payees/7", 204, [["DSSC-Envelope", hdr(e204)]])
    cli("204 with body form instead of header", "DELETE", "/api/v1/payees/7", 204, [ENV_CT],
        dumps({"success": True, "data": e204}), expect_error="DSSC_PROTOCOL_ERROR")
    e200h = r("hc-200h", "GET", "/api/v1/accounts", 200, b"", "")
    cli("200 with header form instead of body", "GET", "/api/v1/accounts", 200,
        [["DSSC-Envelope", hdr(e200h)]], expect_error="DSSC_PROTOCOL_ERROR")
    head = r("hc-head", "HEAD", "/api/v1/accounts", 200, b"", "")
    cli("HEAD header form", "HEAD", "/api/v1/accounts", 200, [["DSSC-Envelope", hdr(head)]])
    expired = dumps({"success": False, "error": {"code": "DSSC_SESSION_EXPIRED",
                                                 "message": "The secure session has expired."}})
    cli("GET: server reports session expired (retry allowed)", "GET", "/api/v1/accounts", 401,
        [["Content-Type", "application/json"]], expired, expect_error="DSSC_SESSION_EXPIRED", auto_retry=True)
    cli("POST: server reports session expired (no automatic retry)", "POST", "/api/v1/transfers", 401,
        [["Content-Type", "application/json"]], expired, expect_error="DSSC_SESSION_EXPIRED", auto_retry=False)
    internal = dumps({"success": False, "error": {"code": "DSSC_INTERNAL_ERROR",
                                                  "message": "Internal error."}})
    cli("PATCH: internal error (no automatic retry)", "PATCH", "/api/v1/payees/7", 500,
        [["Content-Type", "application/json"]], internal, expect_error="DSSC_INTERNAL_ERROR", auto_retry=False)
    cli("PUT: internal error (retry allowed)", "PUT", "/api/v1/payees/7", 500,
        [["Content-Type", "application/json"]], internal, expect_error="DSSC_INTERNAL_ERROR", auto_retry=True)
    cli("GET: proxy error page (no automatic retry)", "GET", "/api/v1/accounts", 502,
        [["Content-Type", "text/html"]], "<html>Bad gateway</html>", expect_error="DSSC_PROTOCOL_ERROR",
        auto_retry=False)
    close = r("hc-close", "POST", "/dssc/v1/session/close", 200, b'{"closed":true}')
    cli("session close response", "POST", "/dssc/v1/session/close", 200, [ENV_CT],
        dumps({"success": True, "data": close}))

    return {
        "description": "HTTP binding. Server cases: request form selection, method-override rejection "
                       "and target handling (section 13.1, step 0 of section 16); the context has no "
                       "method/target because they come from the request (target with a trailing '?' "
                       "stripped). Client cases: expected response form (section 13.2) and whether an "
                       "automatic retry is permitted (section 17.3; auto_retry is true only for "
                       "server-sent retryable codes on idempotent methods). Headers are [name, value] "
                       "pairs; names are case-insensitive.",
        "server": server_cases,
        "client": client_cases,
    }


def _padded(text: str) -> str:
    return text + "=" * ((-len(text)) % 4 or 2)


# ---------------------------------------------------------------------------

def build_all() -> dict[str, dict]:
    return {
        "primitives.json": gen_primitives(),
        "handshake.json": gen_handshake(),
        "handshake_server.json": gen_handshake_server(),
        "handshake_client.json": gen_handshake_client(),
        "envelopes.json": gen_envelopes(),
        "receive.json": gen_receive(),
        "http.json": gen_http(),
    }


def main() -> int:
    check = "--check" in sys.argv
    files = build_all()
    OUT.mkdir(parents=True, exist_ok=True)
    failed = False
    for name, content in files.items():
        content = {"protocol_version": 1, "suite": d.SUITE, **content}
        text = json.dumps(content, indent=2, ensure_ascii=False) + "\n"
        path = OUT / name
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"out of date: {path.relative_to(ROOT)}")
                failed = True
        else:
            path.write_text(text, encoding="utf-8")
            count = sum(len(v) for v in content.values() if isinstance(v, list))
            print(f"wrote {path.relative_to(ROOT)} ({count} cases)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
