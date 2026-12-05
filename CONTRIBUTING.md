# Contributing

## Protocol changes

1. Open an issue with the **Protocol change** template. Describe the problem,
   the proposed change, its security impact and its compatibility impact.
2. Changes that alter bytes on the wire or any computation require a new
   protocol version (`spec/PROTOCOL.md` section 21) and are discussed with
   maintainers of all SDKs before a pull request.
3. Pull requests that change `spec/PROTOCOL.md` must update, in the same pull
   request:
   * the reference implementation (`tools/reference/dssc_ref.py`),
   * the generator and the vectors (`tools/generate_vectors.py`,
     `test-vectors/`),
   * the independent verifier (`tools/verify-node/verify.mjs`),
   * the affected documents and `CHANGELOG.md`.

## Test vectors

* Vectors are append-only within a protocol version. Never change an existing
  expected value; add a new case instead.
* Every new validation rule needs at least one negative vector.
* `python3 tools/generate_vectors.py --check`, `python3 tools/render_examples.py
  --check` and `node tools/verify-node/verify.mjs` must pass.

## Style

* Normative statements use RFC 2119 keywords in capitals.
* Byte layouts are given as `LP()`/`U32()` expressions, never as prose.
* Documentation is written for engineers with no prior knowledge of the
  project.

## Commits

* Use clear, imperative commit subjects (`Clarify target encoding for HEAD requests`).
* One logical change per pull request.
* Never commit keys or credentials. The keys in `test-vectors/` are public test
  keys derived from fixed labels.

## Security issues

Do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
