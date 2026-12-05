"""Reference implementation of DSSC/1 used to generate and check the shared
test vectors.

This module is a test tool, not a production SDK. It follows
spec/PROTOCOL.md literally and favours clarity over performance. All
cryptographic primitives come from the `cryptography` package.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
SUITE = "P256-HKDF-SHA256-A256GCM"
ALGORITHM = "A256GCM"

LABEL_HANDSHAKE = b"DSSC/1 handshake"
LABEL_SIGNATURE = b"DSSC/1 server signature"
LABEL_MASTER = b"DSSC/1 master"
LABEL_TRAFFIC = b"DSSC/1 traffic key"
LABEL_ENVELOPE = b"DSSC/1 envelope"

C2S = "c2s"
S2C = "s2c"

MAX_HANDSHAKE_BODY = 8 * 1024
MAX_ENVELOPE_HEADER = 2048
MAX_SESSION_TTL = 86400

SERVER_ERROR_CODES = {
    "DSSC_MALFORMED_REQUEST",
    "DSSC_UNSUPPORTED_VERSION",
    "DSSC_UNSUPPORTED_ALGORITHM",
    "DSSC_UNAUTHENTICATED",
    "DSSC_SESSION_REQUIRED",
    "DSSC_SESSION_INVALID",
    "DSSC_SESSION_EXPIRED",
    "DSSC_INVALID_KEY_ID",
    "DSSC_UNKNOWN_CLIENT",
    "DSSC_ORIGIN_NOT_ALLOWED",
    "DSSC_STALE_REQUEST",
    "DSSC_REPLAY_DETECTED",
    "DSSC_DECRYPTION_FAILED",
    "DSSC_PAYLOAD_TOO_LARGE",
    "DSSC_RATE_LIMITED",
    "DSSC_INTERNAL_ERROR",
}

ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class DsscError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# --------------------------------------------------------------------------
# Encoding (section 4)
# --------------------------------------------------------------------------

def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str, expected_len: int | None = None) -> bytes:
    """Strict canonical base64url decoding without padding (section 4.1)."""
    if not isinstance(text, str) or not B64URL_RE.match(text) or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    padded = text + "=" * (-len(text) % 4)
    data = base64.urlsafe_b64decode(padded)
    if b64e(data) != text:
        raise ValueError("non-canonical base64url")
    if expected_len is not None and len(data) != expected_len:
        raise ValueError("wrong length")
    return data


def u16(n: int) -> bytes:
    return struct.pack(">H", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(x: bytes | str) -> bytes:
    if isinstance(x, str):
        x = x.encode("utf-8")
    return u32(len(x)) + x


def is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def parse_object(raw: bytes):
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


# --------------------------------------------------------------------------
# Primitives
# --------------------------------------------------------------------------

def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt or None, info=info).derive(ikm)


def private_key_from_scalar(scalar: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())


def public_raw(priv: ec.EllipticCurvePrivateKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def load_public(raw: bytes) -> ec.EllipticCurvePublicKey:
    """Decode an uncompressed P-256 point and validate it (section 8.3 step 10)."""
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("not an uncompressed point")
    # from_encoded_point checks that the point is on the curve.
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def ecdh(priv: ec.EllipticCurvePrivateKey, peer_raw: bytes) -> bytes:
    return priv.exchange(ec.ECDH(), load_public(peer_raw))


def sign_p1363(priv: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    # RFC 6979 deterministic signatures keep generated vectors stable across
    # runs. Verifiers must accept any valid signature (section 8.5).
    r, s = decode_dss_signature(
        priv.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_p1363(pub_raw: bytes, message: bytes, sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        load_public(pub_raw).verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# --------------------------------------------------------------------------
# Handshake (sections 8, 9)
# --------------------------------------------------------------------------

def transcript_hash(*, version, suite, client_id, client_public_key, client_nonce,
                    server_public_key, server_nonce, session_id, issued_at,
                    expires_at, rotation_interval, signing_key_id) -> bytes:
    data = (
        lp(LABEL_HANDSHAKE)
        + u32(version)
        + lp(suite)
        + lp(client_id)
        + lp(client_public_key)
        + lp(client_nonce)
        + lp(server_public_key)
        + lp(server_nonce)
        + lp(session_id)
        + u64(issued_at)
        + u64(expires_at)
        + u32(rotation_interval)
        + lp(signing_key_id)
    )
    return hashlib.sha256(data).digest()


def signature_input(th: bytes) -> bytes:
    return lp(LABEL_SIGNATURE) + th


def derive_master(z: bytes, client_nonce: bytes, server_nonce: bytes, th: bytes) -> bytes:
    return hkdf(z, client_nonce + server_nonce, lp(LABEL_MASTER) + th, 32)


def traffic_key(master: bytes, direction: str, epoch: int) -> bytes:
    return hkdf(master, b"", lp(LABEL_TRAFFIC) + lp(direction) + u32(epoch), 32)


# --------------------------------------------------------------------------
# Key epochs (section 10)
# --------------------------------------------------------------------------

def epoch_at(t: int, issued_at: int, rotation_interval: int) -> int:
    if t < issued_at:
        return 0
    return (t - issued_at) // rotation_interval


def max_epoch(issued_at: int, expires_at: int, rotation_interval: int) -> int:
    return (expires_at - issued_at - 1) // rotation_interval


def sender_epoch(t: int, issued_at: int, expires_at: int, rotation_interval: int) -> int:
    return min(epoch_at(t, issued_at, rotation_interval), max_epoch(issued_at, expires_at, rotation_interval))


def epoch_acceptable(key_id: int, t: int, issued_at: int, expires_at: int, rotation_interval: int) -> bool:
    if key_id < 0 or key_id > max_epoch(issued_at, expires_at, rotation_interval):
        return False
    return abs(key_id - epoch_at(t, issued_at, rotation_interval)) <= 1


# --------------------------------------------------------------------------
# Envelope (sections 11, 12)
# --------------------------------------------------------------------------

ENVELOPE_FIELDS = {
    "encrypted": bool,
    "version": int,
    "algorithm": str,
    "session_id": str,
    "key_id": int,
    "request_id": str,
    "timestamp": int,
    "content_type": str,
    "nonce": str,
    "ciphertext": str,
}


def build_aad(*, version, algorithm, session_id, key_id, direction, request_id,
              timestamp, method, target, status, content_type) -> bytes:
    return (
        lp(LABEL_ENVELOPE)
        + u32(version)
        + lp(algorithm)
        + lp(session_id)
        + u32(key_id)
        + lp(direction)
        + lp(request_id)
        + u64(timestamp)
        + lp(method)
        + lp(target)
        + u16(status)
        + lp(content_type)
    )


def seal(*, master: bytes, session_id: str, key_id: int, direction: str, request_id: str,
         timestamp: int, method: str, target: str, status: int, content_type: str,
         nonce: bytes, plaintext: bytes) -> tuple[dict, bytes]:
    aad = build_aad(version=VERSION, algorithm=ALGORITHM, session_id=session_id, key_id=key_id,
                    direction=direction, request_id=request_id, timestamp=timestamp,
                    method=method, target=target, status=status, content_type=content_type)
    ct = AESGCM(traffic_key(master, direction, key_id)).encrypt(nonce, plaintext, aad)
    env = {
        "encrypted": True,
        "version": VERSION,
        "algorithm": ALGORITHM,
        "session_id": session_id,
        "key_id": key_id,
        "request_id": request_id,
        "timestamp": timestamp,
        "content_type": content_type,
        "nonce": b64e(nonce),
        "ciphertext": b64e(ct),
    }
    return env, aad


def max_envelope_body(max_plaintext: int) -> int:
    return math.ceil((max_plaintext + 16) * 4 / 3) + 1024


def _valid_session_id(s: str) -> bool:
    try:
        b64d(s, 18)
        return True
    except ValueError:
        return False


def _valid_content_type(s: str) -> bool:
    return len(s) <= 255 and all(0x20 <= ord(c) <= 0x7E for c in s)


@dataclass
class Session:
    session_id: str
    master: bytes
    issued_at: int
    expires_at: int
    rotation_interval: int
    revoked: bool = False
    message_count: int = 0


@dataclass
class ReceiveContext:
    receiver: str                       # "server" or "client"
    now: int
    replay_window: int
    max_plaintext: int
    method: str
    target: str
    sessions: dict = field(default_factory=dict)   # server: session_id -> Session
    session: Session | None = None                # client: current session
    status: int = 0                               # client: observed HTTP status
    request_id: str | None = None                 # client: outstanding request id
    seen_request_ids: set = field(default_factory=set)   # server replay cache (session_id, request_id)
    seen_nonces: set = field(default_factory=set)        # client (key_id, nonce)
    max_messages: int = 1_000_000


def receive(raw: bytes, ctx: ReceiveContext, transport: str = "body") -> tuple[bytes, str]:
    """Validate and open an envelope following section 16. Raises DsscError."""
    is_client = ctx.receiver == "client"
    malformed = "DSSC_PROTOCOL_ERROR" if is_client else "DSSC_MALFORMED_REQUEST"
    bad_version = "DSSC_PROTOCOL_ERROR" if is_client else "DSSC_UNSUPPORTED_VERSION"
    bad_alg = "DSSC_PROTOCOL_ERROR" if is_client else "DSSC_UNSUPPORTED_ALGORITHM"

    # Step 1: raw size limits.
    if transport == "header":
        if len(raw) > MAX_ENVELOPE_HEADER:
            raise DsscError("DSSC_PAYLOAD_TOO_LARGE")
        try:
            raw = b64d(raw.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            raise DsscError(malformed)
    elif len(raw) > max_envelope_body(ctx.max_plaintext):
        raise DsscError("DSSC_PAYLOAD_TOO_LARGE")

    obj = parse_object(raw)
    if obj is None:
        raise DsscError(malformed)

    if is_client and transport == "body":
        keys = set(obj.keys())
        if keys == {"success", "data"} and obj["success"] is True and isinstance(obj["data"], dict):
            env = obj["data"]
        elif keys == {"success", "error"} and obj["success"] is False and isinstance(obj["error"], dict):
            err = obj["error"]
            if (set(err.keys()) == {"code", "message"} and isinstance(err["code"], str)
                    and isinstance(err["message"], str) and err["code"] in SERVER_ERROR_CODES):
                raise DsscError(err["code"])
            raise DsscError("DSSC_PROTOCOL_ERROR")
        else:
            raise DsscError("DSSC_PROTOCOL_ERROR")
    else:
        env = obj

    # Step 2: structure and types.
    if set(env.keys()) != set(ENVELOPE_FIELDS.keys()):
        raise DsscError(malformed)
    for name, typ in ENVELOPE_FIELDS.items():
        value = env[name]
        if typ is int:
            if not is_int(value):
                raise DsscError(malformed)
        elif not isinstance(value, typ):
            raise DsscError(malformed)
    if env["encrypted"] is not True:
        raise DsscError(malformed)

    # Steps 3, 4.
    if env["version"] != VERSION:
        raise DsscError(bad_version)
    if env["algorithm"] != ALGORITHM:
        raise DsscError(bad_alg)

    # Step 5: formats.
    try:
        if not _valid_session_id(env["session_id"]):
            raise ValueError
        b64d(env["request_id"], 16)
        nonce = b64d(env["nonce"], 12)
        ct = b64d(env["ciphertext"])
        if len(ct) < 16:
            raise ValueError
        if not _valid_content_type(env["content_type"]):
            raise ValueError
        if not (0 <= env["key_id"] <= 0xFFFFFFFF):
            raise ValueError
        if not (0 <= env["timestamp"] <= 2**53 - 1):
            raise ValueError
    except ValueError:
        raise DsscError(malformed)
    # Step 5a.
    if len(ct) > ctx.max_plaintext + 16:
        raise DsscError("DSSC_PAYLOAD_TOO_LARGE")

    # Step 6: session.
    if is_client:
        session = ctx.session
        if session is None or env["session_id"] != session.session_id:
            raise DsscError("DSSC_RESPONSE_MISMATCH")
    else:
        session = ctx.sessions.get(env["session_id"])
        if session is None or session.revoked:
            raise DsscError("DSSC_SESSION_INVALID")

    # Step 7: expiry.
    if ctx.now >= session.expires_at:
        raise DsscError("DSSC_SESSION_EXPIRED")

    # Step 8 (server binding of subject/client/origin) is performed by the SDK
    # middleware with application context and is outside the vector scope.

    # Step 9: response correlation.
    if is_client and env["request_id"] != ctx.request_id:
        raise DsscError("DSSC_RESPONSE_MISMATCH")

    # Step 10: key epoch window.
    if not epoch_acceptable(env["key_id"], ctx.now, session.issued_at, session.expires_at,
                            session.rotation_interval):
        raise DsscError("DSSC_INVALID_KEY_ID")

    # Step 11: freshness.
    if abs(env["timestamp"] - ctx.now) > ctx.replay_window:
        raise DsscError("DSSC_STALE_REQUEST")

    # Step 12: AEAD.
    direction = S2C if is_client else C2S
    aad = build_aad(version=env["version"], algorithm=env["algorithm"], session_id=env["session_id"],
                    key_id=env["key_id"], direction=direction, request_id=env["request_id"],
                    timestamp=env["timestamp"], method=ctx.method, target=ctx.target,
                    status=ctx.status if is_client else 0, content_type=env["content_type"])
    try:
        plaintext = AESGCM(traffic_key(session.master, direction, env["key_id"])).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise DsscError("DSSC_DECRYPTION_FAILED")

    # Step 13: replay.
    if is_client:
        marker = (env["key_id"], env["nonce"])
        if marker in ctx.seen_nonces:
            raise DsscError("DSSC_REPLAY_DETECTED")
        ctx.seen_nonces.add(marker)
    else:
        marker = (env["session_id"], env["request_id"])
        if marker in ctx.seen_request_ids:
            raise DsscError("DSSC_REPLAY_DETECTED")
        ctx.seen_request_ids.add(marker)
        # Step 14: message cap.
        if session.message_count >= ctx.max_messages:
            raise DsscError("DSSC_RATE_LIMITED")
        session.message_count += 1

    return plaintext, env["content_type"]


# --------------------------------------------------------------------------
# Handshake processing (server side, section 8.3)
# --------------------------------------------------------------------------

HANDSHAKE_REQUEST_FIELDS = {
    "version": int,
    "suite": str,
    "client_id": str,
    "client_public_key": str,
    "client_nonce": str,
}

HANDSHAKE_RESPONSE_FIELDS = {
    "version": int,
    "suite": str,
    "session_id": str,
    "server_public_key": str,
    "server_nonce": str,
    "issued_at": int,
    "expires_at": int,
    "rotation_interval": int,
    "signing_key_id": str,
    "signature": str,
}


def _check_fields(obj: dict, spec: dict) -> bool:
    if set(obj.keys()) != set(spec.keys()):
        return False
    for name, typ in spec.items():
        if typ is int:
            if not is_int(obj[name]) or obj[name] < 0 or obj[name] > 2**53 - 1:
                return False
        elif not isinstance(obj[name], typ):
            return False
    return True


@dataclass
class ServerHandshakeContext:
    registry: dict                      # client_id -> registration dict
    origin: str | None
    subject: str | None
    now: int
    session_ttl: int
    rotation_interval: int
    signing_key: ec.EllipticCurvePrivateKey
    signing_key_id: str
    # Injected randomness (deterministic vectors only).
    server_ephemeral: ec.EllipticCurvePrivateKey
    server_nonce: bytes
    session_id: str


def server_handshake(raw: bytes, ctx: ServerHandshakeContext) -> tuple[dict, dict]:
    if len(raw) > MAX_HANDSHAKE_BODY:
        raise DsscError("DSSC_MALFORMED_REQUEST")
    obj = parse_object(raw)
    if obj is None or not _check_fields(obj, HANDSHAKE_REQUEST_FIELDS):
        raise DsscError("DSSC_MALFORMED_REQUEST")
    if obj["version"] != VERSION:
        raise DsscError("DSSC_UNSUPPORTED_VERSION")
    if obj["suite"] != SUITE:
        raise DsscError("DSSC_UNSUPPORTED_ALGORITHM")
    try:
        if not ID_RE.match(obj["client_id"]):
            raise ValueError
        client_pub = b64d(obj["client_public_key"], 65)
        client_nonce = b64d(obj["client_nonce"], 32)
    except ValueError:
        raise DsscError("DSSC_MALFORMED_REQUEST")

    reg = ctx.registry.get(obj["client_id"])
    if reg is None or not reg.get("enabled", True):
        raise DsscError("DSSC_UNKNOWN_CLIENT")

    allowed = reg.get("allowed_origins", [])
    if reg["type"] == "browser":
        if ctx.origin is None or ctx.origin not in allowed:
            raise DsscError("DSSC_ORIGIN_NOT_ALLOWED")
    elif ctx.origin is not None and allowed and ctx.origin not in allowed:
        raise DsscError("DSSC_ORIGIN_NOT_ALLOWED")

    subject = ctx.subject or ""
    if not subject and not reg.get("allow_unauthenticated", False):
        raise DsscError("DSSC_UNAUTHENTICATED")

    try:
        z = ecdh(ctx.server_ephemeral, client_pub)
    except ValueError:
        raise DsscError("DSSC_MALFORMED_REQUEST")

    server_pub = public_raw(ctx.server_ephemeral)
    ttl = min(reg.get("session_ttl", ctx.session_ttl), MAX_SESSION_TTL)
    issued_at = ctx.now
    expires_at = issued_at + ttl
    th = transcript_hash(version=VERSION, suite=SUITE, client_id=obj["client_id"],
                         client_public_key=client_pub, client_nonce=client_nonce,
                         server_public_key=server_pub, server_nonce=ctx.server_nonce,
                         session_id=ctx.session_id, issued_at=issued_at, expires_at=expires_at,
                         rotation_interval=ctx.rotation_interval, signing_key_id=ctx.signing_key_id)
    master = derive_master(z, client_nonce, ctx.server_nonce, th)
    sig = sign_p1363(ctx.signing_key, signature_input(th))
    response = {
        "version": VERSION,
        "suite": SUITE,
        "session_id": ctx.session_id,
        "server_public_key": b64e(server_pub),
        "server_nonce": b64e(ctx.server_nonce),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "rotation_interval": ctx.rotation_interval,
        "signing_key_id": ctx.signing_key_id,
        "signature": b64e(sig),
    }
    record = {
        "session_id": ctx.session_id,
        "client_id": obj["client_id"],
        "subject": subject,
        "master": master,
        "transcript_hash": th,
        "shared_secret": z,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "rotation_interval": ctx.rotation_interval,
    }
    return {"success": True, "data": response}, record


# --------------------------------------------------------------------------
# Handshake processing (client side, section 8.7)
# --------------------------------------------------------------------------

@dataclass
class ClientHandshakeContext:
    client_id: str
    client_ephemeral: ec.EllipticCurvePrivateKey
    client_nonce: bytes
    pinned_keys: dict                   # signing_key_id -> 65-byte public key


def client_handshake(raw: bytes, ctx: ClientHandshakeContext) -> dict:
    obj = parse_object(raw)
    if obj is None:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    keys = set(obj.keys())
    if keys == {"success", "error"} and obj["success"] is False and isinstance(obj["error"], dict):
        err = obj["error"]
        if (set(err.keys()) == {"code", "message"} and isinstance(err["code"], str)
                and isinstance(err["message"], str) and err["code"] in SERVER_ERROR_CODES):
            raise DsscError(err["code"])
        raise DsscError("DSSC_PROTOCOL_ERROR")
    if keys != {"success", "data"} or obj["success"] is not True or not isinstance(obj["data"], dict):
        raise DsscError("DSSC_PROTOCOL_ERROR")
    d = obj["data"]
    if not _check_fields(d, HANDSHAKE_RESPONSE_FIELDS):
        raise DsscError("DSSC_PROTOCOL_ERROR")
    if d["version"] != VERSION or d["suite"] != SUITE:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    try:
        if not _valid_session_id(d["session_id"]):
            raise ValueError
        server_pub = b64d(d["server_public_key"], 65)
        server_nonce = b64d(d["server_nonce"], 32)
        sig = b64d(d["signature"])
        if not ID_RE.match(d["signing_key_id"]):
            raise ValueError
    except ValueError:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    issued_at, expires_at, interval = d["issued_at"], d["expires_at"], d["rotation_interval"]
    if not (issued_at < expires_at and expires_at - issued_at <= MAX_SESSION_TTL
            and 1 <= interval <= expires_at - issued_at):
        raise DsscError("DSSC_PROTOCOL_ERROR")

    pinned = ctx.pinned_keys.get(d["signing_key_id"])
    if pinned is None:
        raise DsscError("DSSC_UNKNOWN_SIGNING_KEY")

    client_pub = public_raw(ctx.client_ephemeral)
    th = transcript_hash(version=VERSION, suite=SUITE, client_id=ctx.client_id,
                         client_public_key=client_pub, client_nonce=ctx.client_nonce,
                         server_public_key=server_pub, server_nonce=server_nonce,
                         session_id=d["session_id"], issued_at=issued_at, expires_at=expires_at,
                         rotation_interval=interval, signing_key_id=d["signing_key_id"])
    if len(sig) != 64 or not verify_p1363(pinned, signature_input(th), sig):
        raise DsscError("DSSC_SIGNATURE_INVALID")
    try:
        z = ecdh(ctx.client_ephemeral, server_pub)
    except ValueError:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    master = derive_master(z, ctx.client_nonce, server_nonce, th)
    return {
        "session_id": d["session_id"],
        "master": master,
        "transcript_hash": th,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "rotation_interval": interval,
    }
