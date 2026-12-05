# Key and session lifecycles

## Key inventory

| Key | Created | Stored | Used for | Destroyed |
|-----|---------|--------|----------|-----------|
| Server signing key | By the operator (`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`) | Secret manager / HSM / KMS / file with `0600` permissions | Signing handshake transcripts | After rotation, once no client pins it |
| Store-wrapping key | By the operator (32 random bytes, e.g. `openssl rand -base64 32`) | Secret manager / environment variable | Wrapping master secrets in external session stores | After rotation, once no stored session uses it |
| Client ephemeral ECDH key | Client, per handshake | Client memory (non-extractable in browsers) | One ECDH computation | Immediately after the handshake |
| Server ephemeral ECDH key | Server, per handshake | Server memory | One ECDH computation | Immediately after the handshake |
| Shared secret `Z` | Both sides, at handshake | Memory | Deriving `master` | Immediately after deriving `master` |
| Session master secret | Both sides, at handshake | Client memory; server session store (wrapped) | Deriving traffic keys | At session expiry, revocation or client disposal |
| Traffic key `K(direction, epoch)` | Both sides, on demand | Memory (cache optional) | Envelope encryption | When its epoch leaves the acceptance window or the session ends |

## Server signing key rotation

```mermaid
stateDiagram-v2
    [*] --> Generated: operator generates key pair
    Generated --> Pinned: public key shipped in client builds (next to current key)
    Pinned --> Active: server switches signing to the new key
    Active --> Retiring: newer key becomes active
    Retiring --> Removed: clients no longer pin it
    Removed --> [*]
    Active --> Compromised: suspected leak
    Compromised --> Removed: switch key, revoke all sessions, ship clients without it
```

Recommended rotation period: 90 days. Rotation never requires a client to
accept an unpinned key: a new key is pinned **before** it becomes active.

## Session lifecycle

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> Active: signature verified, keys derived
    Active --> Active: requests (epoch advances every rotation_interval)
    Active --> Expired: now ≥ expires_at
    Active --> Revoked: close endpoint, logout, admin revocation, client disabled
    Active --> Exhausted: message cap reached
    Expired --> [*]: keys erased; client re-handshakes on demand
    Revoked --> [*]
    Exhausted --> [*]
```

Timeline with the defaults (`session_ttl = 900 s`, `rotation_interval = 300 s`):

| Time since `issued_at` | Epoch used by senders | Epochs accepted by receivers |
|-------------------------|----------------------|------------------------------|
| 0 – 299 s | 0 | 0, 1 |
| 300 – 599 s | 1 | 0, 1, 2 |
| 600 – 899 s | 2 | 1, 2 |
| ≥ 900 s | — | session expired |

Clients start a new handshake when less than one `rotation_interval` remains,
so the user normally never sees an expiry error.

## Store-wrapping key rotation

1. Add the new wrapping key with a new key identifier to the server
   configuration; keep the old one for decryption only.
2. New sessions are wrapped with the new key.
3. After `session_ttl` (maximum 24 hours) no record uses the old key; remove
   it.
