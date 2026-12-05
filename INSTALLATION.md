# Installation

This repository contains a specification, not a library. "Installing" it means
obtaining the test vectors and tools to test an implementation.

## Requirements

| Tool | Version | Used for |
|------|---------|----------|
| Python | 3.10 or newer | Vector generator and reference implementation |
| `cryptography` (Python) | 43 or newer | Primitives for the reference implementation |
| Node.js | 20 or newer | Independent Web Crypto verifier |
| Docker | 24 or newer | Cross-language conformance matrix (optional) |

## Getting the vectors

Clone the repository:

```bash
git clone https://github.com/dexter-ssc/secure-communication-spec.git
```

No specification release has been tagged yet. Once releases exist, check out a
release tag (`git checkout vX.Y.Z`) rather than `main`.

SDK repositories vendor a copy of `test-vectors/v1/` and record the
specification release it came from. To update an SDK's copy, replace its
vendored directory with the directory from the new tag and run the SDK's test
suite.

## Setting up the tools

```bash
cd secure-communication-spec
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
```

## Verifying your setup

```bash
python3 tools/generate_vectors.py --check   # committed vectors match the generator
python3 tools/render_examples.py --check    # docs/examples.md matches the vectors
node tools/verify-node/verify.mjs           # independent implementation passes all vectors
```

All three commands exit with status 0 on success.
