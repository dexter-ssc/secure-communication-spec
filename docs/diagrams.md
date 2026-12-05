# Sequence and data-flow diagrams

Diagrams use Mermaid and render on GitHub.

## Handshake

```mermaid
sequenceDiagram
    autonumber
    participant C as Client SDK
    participant A as Application auth
    participant S as Server SDK
    participant St as Session store

    C->>C: generate ephemeral P-256 key pair, client_nonce (32 B)
    C->>S: POST /dssc/v1/handshake {version, suite, client_id, client_public_key, client_nonce} + app credentials
    S->>S: size limit, JSON, version, suite, formats
    S->>S: client registration lookup, Origin allowlist
    S->>A: resolve authenticated subject
    A-->>S: subject (or none)
    S->>S: validate client point, generate ephemeral key, server_nonce, session_id
    S->>S: Z = ECDH, TH = SHA-256(transcript), master = HKDF(Z, nonces, TH)
    S->>S: signature = ECDSA(signing key, "DSSC/1 server signature" ‖ TH)
    S->>St: store {session_id, client_id, subject, wrapped master, issued_at, expires_at, rotation_interval}
    S-->>C: 200 {session_id, server_public_key, server_nonce, issued_at, expires_at, rotation_interval, signing_key_id, signature}
    C->>C: check pinned key, recompute TH, verify signature
    C->>C: Z = ECDH, master = HKDF(...), discard ephemeral private key
    C->>C: clock_offset = issued_at − local time
```

## Protected request and response

```mermaid
sequenceDiagram
    autonumber
    participant App as Frontend code
    participant C as Client SDK
    participant S as Server SDK
    participant H as Application handler
    participant St as Session store / replay cache

    App->>C: client.post("/api/v1/transfers", body)
    C->>C: request_id, timestamp = now + offset, key_id = epoch(now)
    C->>C: envelope = AES-256-GCM(K(c2s, key_id), nonce, body, AAD(method, target, ...))
    C->>S: POST /api/v1/transfers  (Content-Type: application/vnd.dssc.envelope+json)
    S->>St: load session
    S->>S: validate order: size, JSON, version, algorithm, formats, session, expiry, subject/origin, key_id, timestamp
    S->>S: decrypt and verify tag
    S->>St: insert (session_id, request_id) — reject if present
    S->>H: decrypted body + session context
    H-->>S: status, content type, body
    S->>S: envelope = AES-256-GCM(K(s2c, epoch), nonce, body, AAD(request_id, method, target, status, ...))
    S-->>C: status {success: true, data: envelope}
    C->>C: check session_id, request_id, key_id, timestamp, decrypt, nonce not seen
    C-->>App: {status, data}
```

## Recovery after expiry

```mermaid
sequenceDiagram
    participant C as Client SDK
    participant S as Server SDK
    C->>S: protected request (expired session)
    S-->>C: 401 {success:false, error:{code:"DSSC_SESSION_EXPIRED"}}
    Note over S: application handler not invoked
    C->>S: new handshake
    S-->>C: new session
    C->>S: same request, new request_id, new session (one retry)
    S-->>C: encrypted response
```

## Data flow

```mermaid
flowchart LR
    subgraph Browser["Client runtime (untrusted user)"]
        UI[Application UI] -->|plaintext| SDK[Client SDK<br/>non-extractable keys]
        SDK -->|plaintext| UI
    end
    subgraph Edge["TLS termination (CDN / WAF / LB)"]
        P[Proxy]
    end
    subgraph Backend["Application server (trusted)"]
        MW[Server SDK middleware] -->|plaintext + session context| HDL[Business logic]
        HDL -->|plaintext response| MW
    end
    Store[(Session store<br/>wrapped master secrets<br/>replay cache)]
    Keys[(Secret manager<br/>signing key, wrapping key)]

    SDK ==>|TLS: envelope ciphertext| P
    P ==>|envelope ciphertext| MW
    MW ==>|TLS: envelope ciphertext| P
    P ==>|envelope ciphertext| SDK
    MW <-->|session records| Store
    Keys -->|loaded at start-up| MW
```

Plaintext exists only inside the client runtime and inside the application
server. Every hop in between carries envelopes.
