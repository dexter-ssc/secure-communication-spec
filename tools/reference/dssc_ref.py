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
LABEL_SUBJECT = b"DSSC/1 subject"
LABEL_MASTER = b"DSSC/1 master"
LABEL_TRAFFIC = b"DSSC/1 traffic key"
LABEL_ENVELOPE = b"DSSC/1 envelope"

C2S = "c2s"
S2C = "s2c"

MAX_HANDSHAKE_BODY = 8 * 1024
MAX_ENVELOPE_HEADER = 2048
MAX_SESSION_TTL = 86400
MAX_SAFE_INTEGER = 2**53 - 1
ENVELOPE_MEDIA_TYPE = "application/vnd.dssc.envelope+json"
METHOD_OVERRIDE_HEADERS = ("x-http-method-override", "x-http-method", "x-method-override")
IDEMPOTENT_METHODS = {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}

# Server error codes and their HTTP status (section 20).
SERVER_ERROR_STATUS = {
    "DSSC_MALFORMED_REQUEST": 400,
    "DSSC_UNSUPPORTED_VERSION": 400,
    "DSSC_UNSUPPORTED_ALGORITHM": 400,
    "DSSC_UNAUTHENTICATED": 401,
    "DSSC_SESSION_REQUIRED": 401,
    "DSSC_SESSION_INVALID": 401,
    "DSSC_SESSION_EXPIRED": 401,
    "DSSC_INVALID_KEY_ID": 401,
    "DSSC_UNKNOWN_CLIENT": 403,
    "DSSC_ORIGIN_NOT_ALLOWED": 403,
    "DSSC_STALE_REQUEST": 400,
    "DSSC_REPLAY_DETECTED": 409,
    "DSSC_DECRYPTION_FAILED": 400,
    "DSSC_PAYLOAD_TOO_LARGE": 413,
    "DSSC_RATE_LIMITED": 429,
    "DSSC_INTERNAL_ERROR": 500,
}

ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SERVER_ID_RE = re.compile(r"^[\x21-\x7e]{1,255}$")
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
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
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


def as_int(v, lo: int = 0, hi: int = MAX_SAFE_INTEGER):
    """Section 4.4: a JSON number is accepted as an integer iff, as an IEEE 754
    double, it is finite, integral and in range. Returns the int or None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    f = float(v)
    if not math.isfinite(f) or f != math.floor(f):
        return None
    n = int(f)
    return n if lo <= n <= hi else None


def parse_object(raw: bytes):
    """Parse a JSON object. Duplicate members: last occurrence wins (section
    4.4), which is Python's default behaviour."""
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def check_fields(obj: dict, spec: dict) -> dict | None:
    """Exact field set and types. Integer fields are normalised to int."""
    if set(obj.keys()) != set(spec.keys()):
        return None
    out = {}
    for name, typ in spec.items():
        v = obj[name]
        if typ is int:
            n = as_int(v)
            if n is None:
                return None
            out[name] = n
        elif typ is bool:
            if not isinstance(v, bool):
                return None
            out[name] = v
        elif not isinstance(v, typ):
            return None
        else:
            out[name] = v
    return out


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
    """Decode an uncompressed P-256 point and validate it (section 8.3 step 12)."""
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
# Handshake (sections 7.1, 8, 9)
# --------------------------------------------------------------------------

def subject_hash(subject: str) -> bytes:
    return hashlib.sha256(lp(LABEL_SUBJECT) + lp(subject)).digest()


def transcript_input(*, version, suite, server_id, client_id, client_public_key, client_nonce,
                     server_public_key, server_nonce, session_id, subject_hash, issued_at,
                     expires_at, rotation_interval, signing_key_id) -> bytes:
    return (
        lp(LABEL_HANDSHAKE)
        + u32(version)
        + lp(suite)
        + lp(server_id)
        + lp(client_id)
        + lp(client_public_key)
        + lp(client_nonce)
        + lp(server_public_key)
        + lp(server_nonce)
        + lp(session_id)
        + lp(subject_hash)
        + u64(issued_at)
        + u64(expires_at)
        + u32(rotation_interval)
        + lp(signing_key_id)
    )


def transcript_hash(**kw) -> bytes:
    return hashlib.sha256(transcript_input(**kw)).digest()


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


def build_aad(*, version, algorithm, server_id, session_id, key_id, direction, request_id,
              timestamp, method, target, status, content_type) -> bytes:
    return (
        lp(LABEL_ENVELOPE)
        + u32(version)
        + lp(algorithm)
        + lp(server_id)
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


def seal(*, master: bytes, server_id: str, session_id: str, key_id: int, direction: str,
         request_id: str, timestamp: int, method: str, target: str, status: int,
         content_type: str, nonce: bytes, plaintext: bytes) -> tuple[dict, bytes]:
    aad = build_aad(version=VERSION, algorithm=ALGORITHM, server_id=server_id, session_id=session_id,
                    key_id=key_id, direction=direction, request_id=request_id, timestamp=timestamp,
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
    server_id: str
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


def parse_protocol_error(obj: dict, status: int) -> str:
    """Return the server code of a well-formed protocol error whose HTTP status
    matches section 20, else DSSC_PROTOCOL_ERROR."""
    err = obj.get("error")
    if (set(obj.keys()) == {"success", "error"} and obj["success"] is False and isinstance(err, dict)
            and set(err.keys()) == {"code", "message"} and isinstance(err["code"], str)
            and isinstance(err["message"], str) and SERVER_ERROR_STATUS.get(err["code"]) == status):
        return err["code"]
    return "DSSC_PROTOCOL_ERROR"


def receive(raw: bytes, ctx: ReceiveContext, transport: str = "body") -> tuple[bytes, str]:
    """Validate and open an envelope following section 16 (steps 1-16).
    Raises DsscError."""
    is_client = ctx.receiver == "client"
    malformed = "DSSC_PROTOCOL_ERROR" if is_client else "DSSC_MALFORMED_REQUEST"

    # Step 1: raw size limits (and header decoding).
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
        if set(obj.keys()) == {"success", "data"} and obj["success"] is True and isinstance(obj["data"], dict):
            obj = obj["data"]
        elif obj.get("success") is False:
            raise DsscError(parse_protocol_error(obj, ctx.status))
        else:
            raise DsscError("DSSC_PROTOCOL_ERROR")

    # Steps 2, 3: version first.
    if "version" not in obj or as_int(obj["version"]) is None:
        raise DsscError(malformed)
    if as_int(obj["version"]) != VERSION:
        raise DsscError("DSSC_PROTOCOL_ERROR" if is_client else "DSSC_UNSUPPORTED_VERSION")

    # Step 4: exact structure and types.
    env = check_fields(obj, ENVELOPE_FIELDS)
    if env is None or env["encrypted"] is not True:
        raise DsscError(malformed)

    # Step 5.
    if env["algorithm"] != ALGORITHM:
        raise DsscError("DSSC_PROTOCOL_ERROR" if is_client else "DSSC_UNSUPPORTED_ALGORITHM")

    # Step 6: formats.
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
        if env["key_id"] > 0xFFFFFFFF:
            raise ValueError
    except ValueError:
        raise DsscError(malformed)
    # Step 7.
    if len(ct) > ctx.max_plaintext + 16:
        raise DsscError("DSSC_PAYLOAD_TOO_LARGE")

    # Steps 8, 9: session and expiry.
    if is_client:
        session = ctx.session
        if session is None or env["session_id"] != session.session_id:
            raise DsscError("DSSC_RESPONSE_MISMATCH")
        if ctx.now >= session.expires_at + ctx.replay_window:
            raise DsscError("DSSC_RESPONSE_STALE")
    else:
        session = ctx.sessions.get(env["session_id"])
        if session is None or session.revoked:
            raise DsscError("DSSC_SESSION_INVALID")
        if ctx.now >= session.expires_at:
            raise DsscError("DSSC_SESSION_EXPIRED")

    # Step 10 (server binding of subject/client/origin) depends on application
    # context; it is covered by each SDK's integration tests.

    # Step 11: response correlation.
    if is_client and env["request_id"] != ctx.request_id:
        raise DsscError("DSSC_RESPONSE_MISMATCH")

    # Step 12: key epoch window.
    if not epoch_acceptable(env["key_id"], ctx.now, session.issued_at, session.expires_at,
                            session.rotation_interval):
        raise DsscError("DSSC_RESPONSE_STALE" if is_client else "DSSC_INVALID_KEY_ID")

    # Step 13: freshness.
    if abs(env["timestamp"] - ctx.now) > ctx.replay_window:
        raise DsscError("DSSC_RESPONSE_STALE" if is_client else "DSSC_STALE_REQUEST")

    # Step 14: AEAD.
    direction = S2C if is_client else C2S
    aad = build_aad(version=VERSION, algorithm=ALGORITHM, server_id=ctx.server_id,
                    session_id=env["session_id"], key_id=env["key_id"], direction=direction,
                    request_id=env["request_id"], timestamp=env["timestamp"], method=ctx.method,
                    target=ctx.target, status=ctx.status if is_client else 0,
                    content_type=env["content_type"])
    try:
        plaintext = AESGCM(traffic_key(session.master, direction, env["key_id"])).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise DsscError("DSSC_DECRYPTION_FAILED")

    # Steps 15, 16.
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
        if session.message_count >= ctx.max_messages:
            raise DsscError("DSSC_RATE_LIMITED")
        session.message_count += 1

    return plaintext, env["content_type"]


# --------------------------------------------------------------------------
# HTTP binding (section 13)
# --------------------------------------------------------------------------

def media_type(content_type: str | None) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def server_target(raw_target: str) -> str:
    """Section 12.1: strip a '?' that introduces an empty query."""
    return raw_target[:-1] if raw_target.endswith("?") else raw_target


def server_receive_http(method: str, raw_target: str, headers: list, body: bytes,
                        ctx: ReceiveContext) -> tuple[bytes, str]:
    """Section 13.1 step 0 followed by section 16. `headers` is a list of
    (name, value) pairs as received."""
    names = [h[0].lower() for h in headers]
    envelope_headers = [v for n, v in headers if n.lower() == "dssc-envelope"]
    ctype = next((v for n, v in headers if n.lower() == "content-type"), None)
    body_form = media_type(ctype) == ENVELOPE_MEDIA_TYPE
    if len(envelope_headers) > 1 or (envelope_headers and body_form):
        raise DsscError("DSSC_MALFORMED_REQUEST")
    if any(n in METHOD_OVERRIDE_HEADERS for n in names):
        raise DsscError("DSSC_MALFORMED_REQUEST")
    ctx.method = method
    ctx.target = server_target(raw_target)
    if body_form:
        return receive(body, ctx, "body")
    if envelope_headers:
        content_length = next((v for n, v in headers if n.lower() == "content-length"), None)
        if "transfer-encoding" in names or (content_length not in (None, "0")) or body:
            raise DsscError("DSSC_MALFORMED_REQUEST")
        return receive(envelope_headers[0].encode("ascii", "replace"), ctx, "header")
    raise DsscError("DSSC_SESSION_REQUIRED")


def client_expects_header_form(method: str, status: int) -> bool:
    return method == "HEAD" or status in (204, 205, 304)


def client_receive_http(method: str, status: int, headers: list, body: bytes,
                        ctx: ReceiveContext) -> tuple[bytes, str]:
    """Section 13.2 response form selection followed by section 16."""
    ctx.status = status
    envelope_headers = [v for n, v in headers if n.lower() == "dssc-envelope"]
    if client_expects_header_form(method, status):
        if len(envelope_headers) != 1:
            raise DsscError("DSSC_PROTOCOL_ERROR")
        return receive(envelope_headers[0].encode("ascii", "replace"), ctx, "header")
    if envelope_headers:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    return receive(body, ctx, "body")


def may_retry_automatically(method: str, code: str, sent_by_server: bool) -> bool:
    """Section 17.3."""
    return (sent_by_server and method in IDEMPOTENT_METHODS
            and code in {"DSSC_SESSION_EXPIRED", "DSSC_SESSION_INVALID", "DSSC_INVALID_KEY_ID",
                         "DSSC_STALE_REQUEST", "DSSC_INTERNAL_ERROR"})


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
    "subject_hash": str,
    "issued_at": int,
    "expires_at": int,
    "rotation_interval": int,
    "signing_key_id": str,
    "signature": str,
}


@dataclass
class ServerHandshakeContext:
    server_id: str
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
        raise DsscError("DSSC_PAYLOAD_TOO_LARGE")
    obj = parse_object(raw)
    if obj is None or "version" not in obj or as_int(obj["version"]) is None:
        raise DsscError("DSSC_MALFORMED_REQUEST")
    if as_int(obj["version"]) != VERSION:
        raise DsscError("DSSC_UNSUPPORTED_VERSION")
    req = check_fields(obj, HANDSHAKE_REQUEST_FIELDS)
    if req is None:
        raise DsscError("DSSC_MALFORMED_REQUEST")
    if req["suite"] != SUITE:
        raise DsscError("DSSC_UNSUPPORTED_ALGORITHM")
    try:
        if not ID_RE.match(req["client_id"]):
            raise ValueError
        client_pub = b64d(req["client_public_key"], 65)
        client_nonce = b64d(req["client_nonce"], 32)
    except ValueError:
        raise DsscError("DSSC_MALFORMED_REQUEST")

    reg = ctx.registry.get(req["client_id"])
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
    sh = subject_hash(subject)
    th = transcript_hash(version=VERSION, suite=SUITE, server_id=ctx.server_id,
                         client_id=req["client_id"], client_public_key=client_pub,
                         client_nonce=client_nonce, server_public_key=server_pub,
                         server_nonce=ctx.server_nonce, session_id=ctx.session_id, subject_hash=sh,
                         issued_at=issued_at, expires_at=expires_at,
                         rotation_interval=ctx.rotation_interval, signing_key_id=ctx.signing_key_id)
    master = derive_master(z, client_nonce, ctx.server_nonce, th)
    sig = sign_p1363(ctx.signing_key, signature_input(th))
    response = {
        "version": VERSION,
        "suite": SUITE,
        "session_id": ctx.session_id,
        "server_public_key": b64e(server_pub),
        "server_nonce": b64e(ctx.server_nonce),
        "subject_hash": b64e(sh),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "rotation_interval": ctx.rotation_interval,
        "signing_key_id": ctx.signing_key_id,
        "signature": b64e(sig),
    }
    record = {
        "session_id": ctx.session_id,
        "client_id": req["client_id"],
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
    server_id: str
    client_id: str
    client_ephemeral: ec.EllipticCurvePrivateKey
    client_nonce: bytes
    pinned_keys: dict                   # signing_key_id -> 65-byte public key
    status: int = 200
    expected_subject: str | None = None


def client_handshake(raw: bytes, ctx: ClientHandshakeContext) -> dict:
    obj = parse_object(raw)
    if obj is None:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    if obj.get("success") is False:
        raise DsscError(parse_protocol_error(obj, ctx.status))
    if (set(obj.keys()) != {"success", "data"} or obj["success"] is not True
            or not isinstance(obj["data"], dict) or ctx.status != 200):
        raise DsscError("DSSC_PROTOCOL_ERROR")
    d = check_fields(obj["data"], HANDSHAKE_RESPONSE_FIELDS)
    if d is None or d["version"] != VERSION or d["suite"] != SUITE:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    try:
        if not _valid_session_id(d["session_id"]):
            raise ValueError
        server_pub = b64d(d["server_public_key"], 65)
        server_nonce = b64d(d["server_nonce"], 32)
        sh = b64d(d["subject_hash"], 32)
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
    th = transcript_hash(version=VERSION, suite=SUITE, server_id=ctx.server_id, client_id=ctx.client_id,
                         client_public_key=client_pub, client_nonce=ctx.client_nonce,
                         server_public_key=server_pub, server_nonce=server_nonce,
                         session_id=d["session_id"], subject_hash=sh, issued_at=issued_at,
                         expires_at=expires_at, rotation_interval=interval,
                         signing_key_id=d["signing_key_id"])
    if not verify_p1363(pinned, signature_input(th), sig):
        raise DsscError("DSSC_SIGNATURE_INVALID")
    if ctx.expected_subject is not None and subject_hash(ctx.expected_subject) != sh:
        raise DsscError("DSSC_SUBJECT_MISMATCH")
    try:
        z = ecdh(ctx.client_ephemeral, server_pub)
    except ValueError:
        raise DsscError("DSSC_PROTOCOL_ERROR")
    master = derive_master(z, ctx.client_nonce, server_nonce, th)
    return {
        "session_id": d["session_id"],
        "master": master,
        "transcript_hash": th,
        "subject_hash": sh,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "rotation_interval": interval,
    }
