## Summary

<!-- Briefly describe what this PR changes and why. Keep PRs focused on a single scoped slice. -->

- Closes #<!-- issue number, or change to Refs #... -->

## Scope

- [ ] Reference SDK (`src/`)
- [ ] Opt-in subpath export (e.g. `./replay-sqlite`)
- [ ] Tests (`test/`)
- [ ] Examples (`examples/`)
- [ ] Protocol specifications (`spec/`)
- [ ] Multilingual whitepapers (`whitepaper/{en,ko,ja}.md`)
- [ ] Governance / CI / Docs

## Verification

<!-- Paste or summarize the exact commands you ran locally. -->

```bash
npm test
node examples/inbound-client/demo.ts
```

- Strict `tsc --noEmit` check (`@types/node@22`): <!-- Pass / N/A (docs-only) -->

## Engineering Invariants Checklist

Please review `CONTRIBUTING.md` before requesting review:

- [ ] **Small, scoped PR**: Addresses one clear roadmap slice or fix without bundling unrelated refactors.
- [ ] **Zero runtime dependencies**: Root entrypoint (`src/index.ts`) adds zero external npm dependencies and uses only Node 22+ `node:crypto` / WebCrypto standard APIs; any runtime-specific adapter (e.g. `node:sqlite`) lives in an opt-in subpath export.
- [ ] **Flat Go-style TypeScript**: Explicit `interface` structs, explicit `{ ok, code, ... }` verification returns, straightforward imperative loops, zero utility-type gymnastics, and explicit `.ts` relative imports.
- [ ] **Zero-Guard & fail-closed security**: No character-rewriting regexes or keyword filters on agent message text; cryptographic, replay, and SSRF/DNS-rebinding checks fail closed.
- [ ] **Deterministic tests & typecheck**: `npm test` and `node examples/inbound-client/demo.ts` pass offline with adversarial edge-case coverage, and `tsc --noEmit` reports zero errors.
- [ ] **Spec & live-server alignment**: Wire contracts, HTTP status boundaries (`404` pre-auth vs `401` auth failure vs `403 -32000 NOT_ACCEPTED` post-auth), ERC-8004 verification rules, and default A2A v1.0 payloads stay aligned with live `in.pomi.to` / `pomi.to` (or any proposed wire change is discussed in a linked issue first and gated behind an opt-in option).
- [ ] **No secrets or live exploits**: No private keys, production credentials, or unpatched vulnerability exploits are included in this PR.
