# Error codes

The normative list is in `spec/PROTOCOL.md` section 20. This page adds the
typical causes and the correct reaction for application developers.

## Wire format

```json
{
  "success": false,
  "error": { "code": "DSSC_SESSION_EXPIRED", "message": "The secure session has expired." }
}
```

## Server codes

| Code | HTTP | Typical cause | SDK reaction | Developer action |
|------|------|---------------|--------------|------------------|
| `DSSC_MALFORMED_REQUEST` | 400 | Client bug, proxy modified the body, wrong `Content-Type` | Surface error | Check that proxies do not rewrite bodies or headers. |
| `DSSC_UNSUPPORTED_VERSION` | 400 | Client newer than server | Surface error | Upgrade the server SDK or pin the client protocol version. |
| `DSSC_UNSUPPORTED_ALGORITHM` | 400 | Client misconfiguration | Surface error | — |
| `DSSC_UNAUTHENTICATED` | 401 | Handshake without application login | Surface error | Log in before calling `initialize()`, or register the client with `allow_unauthenticated`. |
| `DSSC_SESSION_REQUIRED` | 401 | Plain request to a protected route | Surface error | Send the request through the SDK. |
| `DSSC_SESSION_INVALID` | 401 | Session revoked, unknown (store flushed, different cluster), or user changed | Re-handshake; retry once only for idempotent methods | If frequent: check that all nodes share the session store. |
| `DSSC_SESSION_EXPIRED` | 401 | TTL elapsed | Re-handshake; retry once only for idempotent methods | For `POST`/`PATCH`, retry in application code with an idempotency key. |
| `DSSC_INVALID_KEY_ID` | 401 | Large clock drift between server nodes, or client suspended for a long time | Re-handshake; retry once only for idempotent methods | Synchronize server clocks (NTP). |
| `DSSC_UNKNOWN_CLIENT` | 403 | `client_id` not registered or disabled | Surface error | Register the client. |
| `DSSC_ORIGIN_NOT_ALLOWED` | 403 | Page origin not in `allowed_origins` | Surface error | Add the exact origin (scheme, host, port). |
| `DSSC_STALE_REQUEST` | 400 | Request delayed more than the replay window, or server clocks out of sync | Retry once only for idempotent methods | Check NTP, long-running proxies. |
| `DSSC_REPLAY_DETECTED` | 409 | Same request delivered twice (proxy retry, attack) | Surface error | Disable automatic retries of protected requests in proxies. |
| `DSSC_DECRYPTION_FAILED` | 400 | Tampering, or the request target differs between client and server (path rewriting) | Surface error | Configure the external path prefix on the server. |
| `DSSC_PAYLOAD_TOO_LARGE` | 413 | Body above the configured limit | Surface error | Raise `max_plaintext` on both sides, or paginate. |
| `DSSC_RATE_LIMITED` | 429 | Handshake rate limit or session message cap | Back off | — |
| `DSSC_INTERNAL_ERROR` | 500 | Session store unavailable, configuration error | Retry once with back-off only for idempotent methods | Check server logs (they contain the cause; the response does not). |

## Client-only codes

| Code | Meaning | Developer action |
|------|---------|------------------|
| `DSSC_PROTOCOL_ERROR` | Response is not a valid DSSC/1 message (for example an HTML error page from a proxy, or unencrypted data) | Check what sits between client and server. |
| `DSSC_UNKNOWN_SIGNING_KEY` | Server signs with a key the client does not pin | Ship clients with the new public key before activating it on the server. |
| `DSSC_SIGNATURE_INVALID` | Handshake response was modified or signed by another key | Treat as a possible attack. |
| `DSSC_RESPONSE_MISMATCH` | Response belongs to a different request or session | Treat as a possible attack or a caching proxy bug. |
| `DSSC_REPLAY_DETECTED` | A response nonce was seen before | Treat as a possible attack. |
| `DSSC_RESPONSE_STALE` | Response timestamp, key epoch or session lifetime outside the window | Check for delaying proxies. Not retried automatically. |
| `DSSC_SUBJECT_MISMATCH` | Session bound to a different account than the application expects | Treat as a possible attack; log the user out. |
| `DSSC_DECRYPTION_FAILED` | Response tag invalid | Treat as a possible attack; check path rewriting. |
