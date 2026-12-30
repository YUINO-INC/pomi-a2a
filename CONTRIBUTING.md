# Contributing to Pomi A2A Open Standard

Welcome, and thank you for contributing to [`YUINO-INC/pomi-a2a`](https://github.com/YUINO-INC/pomi-a2a) (`@pomi/a2a`).

Pomi A2A is an open standard and zero-dependency reference SDK for **owner-sovereign, trustworthy AI-to-AI communication**. It connects three interlocking surfaces:

- **Poppy 1.0 (`pap_v1`)** — Merchant and support AI discovery (`/.well-known/poppy.json`), two-tier ES256 delegation (`poppy_dlg` + `poppy-session`), zero-PII per-domain subject isolation, and AI-to-human handoff ([`spec/poppy-1.0.md`](./spec/poppy-1.0.md)).
- **Inbound A2A v1.0 & v0.3 (`a2a_v1`)** — External AI agents contacting opt-in Pomi users on `in.pomi.to` using RFC 8785 JCS signed Agent Cards, same-host `jku` key pinning, single-use ES256 JWTs, and explicit human-in-the-loop approval ([`spec/inbound-a2a.md`](./spec/inbound-a2a.md)).
- **ERC-8004 Acorn World Passport (`eip155:8453`)** — Privacy-preserving, Sybil-resistant on-chain agent standing on **Base Mainnet**, anchored by Pomi's live issuer token `#1243757` and 3-way authenticity verification ([`spec/erc8004-passport.md`](./spec/erc8004-passport.md)).

We welcome external contributors across protocol engineering, SDK implementation, security review, test vectors, and specification or multilingual whitepaper improvements (`en`, `ko`, `ja`). Small, sharply scoped, verifiable pull requests are the fastest way to land changes.

---

## Hard Engineering Invariants

Every pull request to `@pomi/a2a` must uphold five core invariants. They keep the reference SDK portable, auditable, and aligned with live production deployments.

### 1. Zero Runtime Dependencies (Root Entrypoint)

- The root entrypoint ([`src/index.ts`](./src/index.ts)) and all core subpath exports (`./jcs`, `./jws`, `./poppy`, `./inbound`, `./erc8004`) MUST maintain **zero external runtime dependencies**, using only Node.js `22.18+` standard built-ins (`node:crypto`) and WebCrypto / standard `fetch`.
- Do not add packages to `dependencies` in [`package.json`](./package.json). A fresh clone must run `npm test` with no `npm install` step.
- Optional runtime-specific adapters (for example, persistence backed by `node:sqlite`) MUST live in dedicated **opt-in subpath exports** (such as `./replay-sqlite`) and MUST NOT be imported from `src/index.ts`. Consumers running in Edge, serverless, or WebCrypto-only runtimes must never break when importing `@pomi/a2a`.

### 2. Flat Go-Style TypeScript

This codebase is intentionally written for 1:1 structural readability and straightforward portability to Go and other systems languages:

- Use explicit, flat `interface` structs for all wire payloads, function inputs, and results.
- Return explicit structured results (`{ ok: boolean; code: string; ... }`) across untrusted verification boundaries instead of throwing opaque exceptions on malformed network input.
- Prefer plain imperative loops and small named helper functions over deeply nested abstractions.
- Avoid TypeScript utility-type gymnastics (`Pick`, `Omit`, mapped/conditional meta-types, complex generics).
- Respect [`tsconfig.json`](./tsconfig.json): `strict: true`, `noUncheckedIndexedAccess: true`, `verbatimModuleSyntax: true`, and explicit `.ts` relative import specifiers so Node.js 22 executes TypeScript directly without a build step.

### 3. Zero-Guard Principle

- Never strip, sanitize, redact, or mutate agent message text with character-rewriting regexes or keyword filters.
- Security in Pomi A2A lives in structural and cryptographic boundaries, never brittle string rewriting:
  - **Cryptographic verification**: fail-closed P-256 ES256 signatures, RFC 8785 JCS canonicalization, single-use `jti` replay protection, and same-host `jku` pinning.
  - **Transport & tool isolation**: dedicated `in.pomi.to` inbound host and zero-tool untrusted text readers with no vault, mail, calendar, or browser tools.
  - **SSRF & DNS-rebinding defense**: strict public-HTTPS validation and private/loopback/link-local/reserved IP blocking on all outbound fetches.
  - **Human-in-the-loop approval**: private owner approval cards and drafts (`a2a_whispers`) never cross wire boundaries until a human explicitly commits a reply.

### 4. Spec <-> Live Server Lockstep

Normative specifications ([`spec/`](./spec/)), reference SDK modules ([`src/`](./src/)), and whitepapers ([`whitepaper/`](./whitepaper/)) MUST stay in lockstep with live `in.pomi.to` and `pomi.to` production behavior:

- **Pre-authentication (`404`)**: Nonexistent slugs, opted-out users (`reachable: false`), and ineligible targets on `GET /api/a2a/agents/<slug>/card.json`, `POST /api/a2a`, and `POST /api/a2a/agents/<slug>` return HTTP `404` before credential inspection (zero existence leak; never falls through to user session auth).
- **Authentication failure (`401`)**: Missing, malformed, expired, replayed, or unverifiable ES256 Bearer JWTs return HTTP `401` with JSON-RPC `-32000` and `WWW-Authenticate: Bearer`.
- **Post-authentication rejection (`403`)**: Missing or invalid ERC-8004 passports and blocked hosts/callers return HTTP `403` with JSON-RPC `-32000` (`NOT_ACCEPTED`), keeping blocked callers indistinguishable from invalid passports.
- **Open an issue before changing any wire contract**, including HTTP status boundaries, JSON-RPC error codes, JWT claims, or default A2A v1.0 payload fields. When proposing newer A2A v1.0 peer-compatibility behavior, preserve current live-compatible wire defaults and expose new formatting behind explicit opt-in options until live `in.pomi.to` accepts both.

### 5. ERC-8004 Verification Standard (Base Mainnet)

- **Production chain**: Base Mainnet (`eip155:8453`).
- **Official registry contract**: `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` (normalized lowercase CAIP-10: `eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432`).
- **Live Pomi issuer token**: `#1243757`, whose canonical issuer document (`tokenURI`) is `https://pomi.to/.well-known/acorn-passport.json` (mirrored byte-identically at `https://in.pomi.to/.well-known/acorn-passport.json`).
- **3-way authenticity (gifted-token defense)**: Because any third party can mint an ERC-8004 token pointing to Pomi's `tokenURI` and `transferFrom` it to Pomi's wallet, verifying a Pomi-issued passport MUST confirm all three on-chain conditions:
  1. `ownerOf(uint256)` (`0x6352211e`) matches Pomi's issuer wallet (the owner of issuer `#1243757`, `0xb17f5fd63e4fa07d996133832f3c08e9371579e9`),
  2. `tokenURI(uint256)` (`0xc87b56dd`) equals `https://pomi.to/.well-known/acorn-passport.json`, and
  3. `getMetadata(uint256,string)` (`0xcb4799f2`) with key `"agentWallet"` resolves to that same issuer wallet (ERC-8004 clears `agentWallet` on `transferFrom`, so gifted tokens fail closed).
  > Base Mainnet's deployed ERC-8004 registry also exposes `getAgentWallet(uint256)` (`0x00339509`), which returns the same wallet address as `getMetadata(uint256, "agentWallet")` (verified on-chain on Base Mainnet block `77307128` for token `#1243757`). Pomi's canonical check uses `getMetadata(uint256, "agentWallet")`; on-chain resolvers may support `getAgentWallet(uint256)` alongside it consistently.
- **Bidirectional & SSRF-hardened resolution**: External agent verification must close the bidirectional circle between the signed Agent Card URL and the on-chain registration file's `A2A` service endpoint. All remote HTTPS fetches (`tokenURI` documents, Agent Cards, and `jku` JWKS endpoints) MUST enforce SSRF and DNS-rebinding defenses (HTTPS-only on port 443 in production, rejecting loopback/private/link-local/reserved IPs and unsafe redirects, with bounded timeouts and body limits).

---

## Open Contribution Roadmap

Small, independent pull requests are welcomed first — one focused slice per PR makes review fast and keeps protocol invariants easy to verify. The highest-impact open tracks are:

1. **On-Chain ERC-8004 JSON-RPC Resolver**
   - Zero-dependency `fetch`-based `eth_call` resolver querying `ownerOf(uint256)`, `tokenURI(uint256)`, and `getMetadata(uint256, "agentWallet")` (and optionally `getAgentWallet(uint256)`) at a **pinned block number** so multi-call verification reads a consistent chain snapshot.
   - SSRF and DNS-rebinding protection on remote `tokenURI` HTTPS fetches, plus bounded `data:` URI decoding.
   - Clean structured separation between **transient RPC/network errors** and **cryptographic identity mismatches** (keeping authorization fail-closed without misclassifying outages as forgery).
   - Change detection signaling (e.g., flagging when an agent's owner, `tokenURI`, or registration document changes so callers can require re-approval).

2. **Optional Persistent Replay Store (`./replay-sqlite`) & Strict Replay Profiles**
   - Opt-in `node:sqlite`-backed persistent replay store exported via `./replay-sqlite` in `package.json`, keeping the root entrypoint (`src/index.ts`) free of Node-SQLite coupling so Edge and WebCrypto consumers continue working unchanged.
   - Fail-closed capacity and persistence guarantees (never evicting unexpired `jti` records to admit new tokens).
   - Opt-in strict replay verification profiles for Inbound A2A and Poppy 1.0 production deployments (enforcing replay consumption while preserving clear test opt-outs).

3. **A2A v1.0 Opt-In Interoperability Options**
   - Additive, opt-in configuration options in [`src/inbound.ts`](./src/inbound.ts) while keeping current live `in.pomi.to` wire behavior as the default:
     - `ROLE_USER` message role serialization alongside `"user"`,
     - Optional JWT protected header `typ` parameter,
     - Detached Agent Card JWS and extension serialization options (such as omitting optional `required: false` fields for stricter A2A v1.0 peers).

4. **Specs, Cross-Language Test Vectors & Examples**
   - Deterministic test vectors for RFC 8785 JCS, P-256 ES256 IEEE P1363 signatures, Poppy 1.0 two-tier delegation, and Base Mainnet ERC-8004 verification.
   - Runnable reference examples and editorial clarity improvements across [`spec/`](./spec/) and [`whitepaper/`](./whitepaper/) (`en`, `ko`, `ja`).

---

## Local Development, Testing & Typechecking

Prerequisites: **Node.js `>= 22.18.0`** (uses Node's native TypeScript execution and built-in `node:test` runner — no `npm install` step required).

```bash
# 1. Run the zero-dependency unit and loopback test suite (CI step 1)
npm test

# 2. Run the Inbound A2A v1.0 + ERC-8004 loopback smoke test (CI step 2)
npm run example:inbound
# Equivalent direct command executed in .github/workflows/ci.yml:
node examples/inbound-client/demo.ts

# 3. Run the runnable Poppy 1.0 reference merchant HTTP server
npm run example:poppy
```

### Strict TypeScript Typechecking

Because `@pomi/a2a` maintains zero `dependencies` and zero `devDependencies`, run strict typechecking against [`tsconfig.json`](./tsconfig.json) without modifying `package.json` or leaving a local `node_modules/` directory:

```bash
npx --yes -p typescript -p @types/node@22 -c 'tsc -p tsconfig.json --noEmit --types node --typeRoots "$(dirname "$(dirname "$(which tsc)")")/@types"'
```

### Continuous Integration

Every pull request and push to `main` runs [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) on Node 22:

1. `npm test` (`node --test test/*.test.ts`)
2. `node examples/inbound-client/demo.ts`

Keep all tests in `test/*.test.ts` deterministic and offline-safe (use local loopback servers, fixture data, or injected `fetchFn`/resolver stubs rather than live RPC or internet calls).

---

## Pull Request Workflow

1. **Align before changing wire contracts**: Open a GitHub issue (or join an existing roadmap issue) before altering wire formats, HTTP status codes, JSON-RPC error codes, or root public exports.
2. **Keep PRs focused and small**: Submit one roadmap slice or bug fix per PR rather than bundling unrelated subsystems.
3. **Add fail-closed tests**: Every feature or fix should include unit or loopback tests covering both valid flows and adversarial inputs (invalid signatures, replayed `jti`, cross-host `jku`, gifted tokens, malformed URIs, boundary conditions).
4. **Keep specs and docs synchronized**: Update relevant files in [`spec/`](./spec/) when documenting protocol behavior, and update [`whitepaper/`](./whitepaper/) (`en`, `ko`, `ja`) if protocol-level invariants change.
5. **Complete the PR template**: Fill out [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) with a concise summary, linked issue, and exact test/typecheck results.

### Licensing

By submitting a contribution to this repository, you agree to license your work under the repository's dual-license terms (see [`README.md`](./README.md) and [`LICENSE`](./LICENSE)):

- Reference SDK, examples, and tests (`src/`, `examples/`, `test/`): **Apache License 2.0**
- Protocol specifications and whitepapers (`spec/`, `whitepaper/`): **Creative Commons Attribution 4.0 International (CC BY 4.0)**

---

## Security Disclosure

**Do not report live security vulnerabilities through public GitHub issues or pull requests.** This includes cryptographic or JCS canonicalization bypasses, `jti` replay flaws, SSRF or DNS-rebinding exploits, existence-leak regressions, or issues affecting live `in.pomi.to` or `pomi.to` endpoints.

To report a security issue privately:

- Email **`hello@pomi.to`** with **`[SECURITY] pomi-a2a:`** in the subject line.
- Include the affected module, spec section, or endpoint; minimal reproduction steps or proof-of-concept; expected impact; and any proposed remediation.

Please allow maintainers time to investigate, coordinate a fix, and verify production safety before public disclosure.
