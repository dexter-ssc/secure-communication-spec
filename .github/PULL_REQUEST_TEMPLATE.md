## Summary

<!-- What does this change and why? Link the issue. -->

## Type

- [ ] Clarification (no change to bytes or behaviour)
- [ ] New or corrected test vectors
- [ ] Tooling / documentation
- [ ] Protocol change (issue approved: #)

## Checklist

- [ ] `python3 tools/generate_vectors.py --check` passes
- [ ] `python3 tools/render_examples.py --check` passes
- [ ] `node tools/verify-node/verify.mjs` passes
- [ ] Existing vector cases are unchanged (vectors are append-only)
- [ ] Reference implementation, verifier and documents updated together
- [ ] `CHANGELOG.md` updated
- [ ] No keys or credentials added (test keys are derived from fixed labels)
