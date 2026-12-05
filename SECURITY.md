# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities in the protocol, the test vectors or
the reference tooling **privately** through GitHub's private vulnerability
reporting:

**Security → Report a vulnerability** on
https://github.com/dexter-ssc/secure-communication-spec/security/advisories/new

Do not open public issues for security problems. Include:

* the affected section of `spec/PROTOCOL.md` or the affected file;
* a description of the attack and the attacker capabilities it needs
  (see `docs/threat-model.md` for the attacker classes);
* a proof of concept if available.

Vulnerabilities in a specific SDK should be reported in that SDK's repository.
If you are unsure where a problem belongs, report it here.

## Supported versions

| Specification release | Protocol versions | Supported |
|-----------------------|-------------------|-----------|
| 0.1.x | 1 | Yes (draft) |

## Security status

* The protocol is a draft. It has **not** been reviewed by an independent
  auditor; an internal security review will be published before the first SDK
  release. Do not rely on it as the only protection for sensitive data until
  an external review has been completed.
* DSSC/1 does not stop an active intermediary that can read application
  credentials from opening its own session as the user (threat T25 in
  `docs/threat-model.md`).
* DSSC/1 is built only from standard primitives (P-256 ECDH and ECDSA,
  HKDF-SHA-256, AES-256-GCM, SHA-256) and does not define new cryptographic
  algorithms.
* DSSC/1 requires TLS and does not replace it.
* DSSC/1 does not protect data from the end user or from code running in the
  client (see `docs/browser-security.md`).

## Severity and release policy

Findings are classified as Critical, High, Medium or Low. A specification
release that removes the `draft` status, and any SDK release with version
`1.0.0` or later, is only made when no Critical or High finding is open.
