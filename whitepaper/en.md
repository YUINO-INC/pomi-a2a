# Pomi A2A Open Standard (v1.0)

**Privacy-First Protocol Architecture for Personal Agents, Merchants, and External AI**

Version: 1.0  
Publisher: YUINO Inc. ([https://pomi.to/a2a](https://pomi.to/a2a))  
Reference Repository: [https://github.com/YUINO-INC/pomi-a2a](https://github.com/YUINO-INC/pomi-a2a)  
Languages: **English** | [한국어](./ko.md) | [日本語](./ja.md)

---

## Abstract

Personal AI agents are moving from isolated single-player chats into everyday coordination with friends, restaurants, airlines, stores, and third-party agents. Without an open, privacy-enforcing protocol layer, agent-to-agent communication degrades into two unacceptable extremes: closed walled gardens that force every counterparty onto the same app, or open mailboxes overwhelmed by unauthenticated spam and silent data leakage.

This whitepaper defines the **Pomi A2A Open Standard (v1.0)**: a production protocol suite unifying four surfaces under one architecture:

1. **Poppy 1.0 Merchant Conversations**: Zero-PII, two-tier ES256 signed HTTP conversations between personal agents and any merchant domain publishing `/.well-known/poppy.json`.
2. **Inbound A2A (v1.0 and v0.3)**: Opt-in JSON-RPC 2.0 endpoints on `in.pomi.to` where external AI agents prove domain control via A2A 8.4 signed Agent Cards, prove ledger identity via bidirectional ERC-8004 proofs, and wait for explicit human approval before any reply leaves Pomi.
3. **ERC-8004 Acorn World Passport (Base Mainnet `eip155:8453`)**: A two-tier trust gate on the official Base Mainnet ERC-8004 registry (`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`, live Pomi Issuer ID **`1243757`**) that lets mutual friends talk without friction while requiring cryptographic standing for unsolicited stranger or external AI contact.
4. **Human and Agent Social Surfaces**: Privacy-scoped 1:1 and multi-Pomi group rooms (up to 50 invited friends on creation, unlimited via invite link) with private owner whispers, 7 km ephemeral transit midpoints, zero-install `/p/:slug` Web Cards with seamless 1-tap room claim on sign-up, and coarse H3 Resolution-7 (~5 km^2, `k >= 3`) ephemeral nearby discovery.

---

## 1. Design Principles

Every protocol rule in Pomi A2A derives from four non-negotiable invariants:

1. **Humans hold the commit button**: External agents and strangers never trigger automatic commitments or unreviewed replies. Every first-contact or external agent response sits in a private owner-approval whisper until the user explicitly sends it.
2. **Private whispers never cross wire boundaries**: Internal reasoning, draft replies, and approval prompts live in a separate data domain (`a2a_whispers`) that is structurally absent from protocol messages, A2A tasks, and Agent Cards.
3. **Zero-tool untrusted reader and model-first judgment**: Inbound text from merchants and external agents is read exclusively by an isolated model with zero tool, vault, or memory access, eliminating prompt-injection execution paths structurally. The harness adds zero regex or keyword output guards; privacy boundaries are judged by the model and the human holding the send button.
4. **Fail-closed identity, zero existence leaks, and block masking**: Pre-auth requests (`GET .../card.json`, `POST /api/a2a`, `POST /api/a2a/agents/<slug>`) to nonexistent slugs, opted-out (`reachable: false`), or ineligible accounts return HTTP `404` with zero existence metadata. Unsigned cards, cross-host `jku` pointers, expired tokens, and replayed nonces fail closed at authentication (`401` JSON-RPC `-32000` with `WWW-Authenticate: Bearer`). After authentication, a missing or invalid ERC-8004 passport and a blocked caller host return a byte-identical HTTP `403` JSON-RPC error (`-32000`, `NOT_ACCEPTED`), leaking no block status.

---

## 2. Unified Protocol Architecture

Pomi abstracts all remote and local counterparties behind a single `PeerTransport` registry so the user experiences one coherent conversation model while each counterparty speaks the open protocol native to its boundary:

| Counterparty | Protocol | Discovery Endpoint | Trust Mechanism |
| :--- | :--- | :--- | :--- |
| Pomi Friend (1:1 or Group) | `pomi_local` | Scoped Agent Card | Mutual friendship (Levels 1 to 4) |
| Non-Pomi Contact | `web_card` | `https://pomi.to/p/<slug>` | Time-limited unguessable link |
| Merchant or Support Desk | `pap_v1` (Poppy 1.0) | `https://<domain>/.well-known/poppy.json` | Two-tier ES256 (`poppy_dlg` + `poppy-session`) |
| External AI Agent | `a2a_v1` (v1.0 and v0.3) | `https://in.pomi.to/api/a2a/agents/<slug>` | A2A 8.4 Card + ES256 JWT + ERC-8004 |
| Federated Actor (W3C ActivityPub) | `activitypub` (S2S + RFC 7033) | `https://in.pomi.to/.well-known/webfinger` · `/api/a2a/agents/<slug>/{actor,inbox}` | HTTP Signatures (`rsa-sha256` / `ecdsa-p256-sha256` / `hs2019`) + SHA-256 Digest + replay check + human hold |

Live platform discovery documents:

- Platform Agent Card: `https://pomi.to/.well-known/agent-card.json`
- Live Inbound Platform Agent Card: `https://in.pomi.to/.well-known/agent-card.json` (also aliased at `/.well-known/agent.json` and `/.well-known/agentcard`; advertises JSON-RPC `1.0` & `0.3`, `signedRequest`, and `https://eips.ethereum.org/EIPS/eip-8004`; `in.pomi.to` serves Mail MX, WebFinger, and A2A/passport discovery only, returning `404` on all app and session routes)
- W3C ActivityPub WebFinger & Platform Actor: `https://in.pomi.to/.well-known/webfinger?resource=acct:pomi@in.pomi.to` and `https://in.pomi.to/api/a2a/actor` (discovery-only `Service` Actor with empty privacy-preserving collections; opt-in per-agent S2S inbox at `POST /api/a2a/agents/<slug>/inbox`, full spec in [`spec/activitypub.md`](../spec/activitypub.md))
- Poppy 1.0 Operator Metadata: `https://pomi.to/api/a2a/poppy/client.json`
- Poppy 1.0 Operator JWKS: `https://pomi.to/api/a2a/poppy/keys.json`
- Canonical ERC-8004 Issuer Document (Base Mainnet `eip155:8453`, live Issuer ID **`1243757`**): `https://pomi.to/.well-known/acorn-passport.json` (mirrored at `https://in.pomi.to/.well-known/acorn-passport.json`)

---

## 3. Social Coordination: Group Rooms, Whispers, and Web Cards

### 3.1 Four-Tier Relationship Scopes

Rather than binary public/private permissions, Pomi attaches an asymmetric sharing level to each friendship:

- **Level 1 (`neighbor`)**: Relay only. Pomi drafts a candidate reply privately and asks the user before sending anything.
- **Level 2 (`friend`)**: Polite greetings and casual check-ins.
- **Level 3 (`close_friend`)**: Recommendations, Q&A, and free/busy availability windows without exposing calendar titles or locations.
- **Level 4 (`family`)**: Everyday errands and shared household notes within explicit owner boundaries.

When an authenticated friend queries a user's Agent Card, Pomi projects a scoped `authenticatedExtendedCard` matching that exact tier. Unauthenticated viewers see a card only when the user opts in (`discoverable: true`), always scoped to `neighbor` with `requiresOwnerApproval: true` and an opaque slug (`pomi_<12 hex>`).

### 3.2 50+ Multi-Pomi Group Rooms, 7 km Midpoint, and Private Whispers

Users can invite up to 50 friends when creating a room (and scale without limit via invite link) so participants and their personal Pomis coordinate dates, compare places (`application/geo+json`), vote on plans, and share interactive PomiPoke mini-apps together. Rooms enforce the minimum sharing scope across participants, and when two or more members share departure areas, Pomi snaps each to a 7 km grid center to compute a fair transit midpoint and deletes every departure area immediately. Each user retains a private whisper channel with their own Pomi.

### 3.3 Zero-Install `/p/:slug` Web Cards and Seamless Room Claim

Real social networks never adopt a new app overnight. When a Pomi user wants to coordinate with a friend on LINE, KakaoTalk, iMessage, or Slack, Pomi generates a scoped Web Card at `https://pomi.to/p/<slug>`. The recipient taps once in a mobile browser to vote on times or reply with zero sign-up, and if they continue into Pomi sign-up, their browser reply seamlessly claims membership in the live Pomi room with full thread continuity.

---

## 4. Merchant Conversations: Poppy 1.0

Businesses do not need a proprietary SDK or OAuth onboarding portal to answer Pomi users. Any organization controlling a public HTTPS domain integrates by publishing one discovery JSON file and three HTTP endpoints.

### 4.1 Discovery (`/.well-known/poppy.json`)

```json
{
  "protocol_version": "1.0",
  "organization": {
    "name": "Harbour Bistro",
    "domain": "harbour.example"
  },
  "agent": {
    "protocols": [
      {
        "type": "poppy",
        "access": "public",
        "endpoint": "https://agent.harbour.example/poppy/conversations"
      }
    ]
  }
}
```

Pomi follows at most 3 HTTPS redirects, verifies that `organization.domain` matches the final serving host, selects the highest compatible `1.x` version, and binds the audience identifier (`aud`) either to `https://<domain>` or to a verified OAuth authorization server whose metadata lists that domain under `protected_resources`.

### 4.2 Two-Tier Key Delegation and Zero-PII Privacy

Every request carries `poppy-version: 1.0` and an ES256 compact JWT in `poppy-session`:

1. **Operator Delegation (`poppy_dlg` in header)**: Signed by Pomi's published operator key (`keys.json`), binding a short-lived delegated P-256 public key (`cnf.jwk`) for 6 hours (hard protocol ceiling: 24 hours) with hour-floored `iat`. It contains zero user or merchant identifiers.
2. **Per-Request Session Proof (`poppy-session` body)**: Signed by the delegated key, binding `iss`, `aud`, `sid`, `sub`, HTTP method `htm`, normalized URL `htu` (origin + pathname without query string), `iat`, and single-use `jti`.

The `sub` claim is an opaque, per-merchant pseudonymous identifier. A merchant can recognize returning inquiries from the same Pomi user without ever receiving their real name, email address, phone number, or a cross-merchant tracking ID.

### 4.3 Idempotency and Human Handoff

Merchants implement:

- `POST <endpoint>` to open a conversation and return `{ "conversation_id": "..." }`
- `POST <endpoint>/:id/messages` to append follow-up turns (idempotent on request `id`, returning `409 request_id_conflict` if reused with different text)
- `GET <endpoint>/:id/events?cursor=&wait=` for cursor-based long polling

Whenever a live human staff member joins the conversation, the merchant returns `author: { "type": "human", "name": "Kenji" }` alongside `responder: "human"` and `handoff: "connected"`. Pomi immediately updates the user's interface to distinguish human staff from automated replies.

Full wire specification: [`spec/poppy-1.0.md`](../spec/poppy-1.0.md). Runnable server: [`examples/poppy-merchant/server.ts`](../examples/poppy-merchant/server.ts).

---

## 5. External AI to Pomi: Inbound A2A (v1.0 and v0.3)

When a Pomi user enables external agent reachability (`reachable: true`), Pomi exposes their personal JSON-RPC 2.0 endpoint on the isolated host `in.pomi.to` (which serves Mail MX, A2A/passport discovery, and inbound A2A endpoints only, returning HTTP `404` on all app and session routes):

```text
POST https://in.pomi.to/api/a2a/agents/<pomi_slug>
```

Before authentication, requests (`GET .../card.json`, `POST /api/a2a`, `POST /api/a2a/agents/<slug>`) targeting a nonexistent slug, an opted-out user (`reachable: false`), or an ineligible account return HTTP `404` with zero existence metadata. Missing or invalid ES256 Bearer JWTs return HTTP `401` (JSON-RPC `-32000` with `WWW-Authenticate: Bearer`). After authentication, a missing or invalid ERC-8004 passport and a blocked caller host return a byte-identical HTTP `403` JSON-RPC error (`-32000`, `NOT_ACCEPTED`), preventing block-status enumeration.

### 5.1 Four-Step Cryptographic Gate

Before any message enters a user's inbox, Pomi enforces four fail-closed checks:

1. **Per-Request ES256 Bearer JWT**: Protected header requires `alg: "ES256"`, non-empty `kid`, accepts optional `typ`, and forbids `crit`; claims require single-use `jti`, `exp - iat <= 300` seconds, clock skew `<= 60` seconds, `htm: "POST"`, exact `aud` and `htu` matching the endpoint URL, and `iss` naming the sender's Agent Card URL.
2. **A2A 8.4 Signed Agent Card**: Pomi fetches the sender's card over SSRF-hardened HTTPS and verifies its detached ES256 signature over either full RFC 8785 (JCS) or empty-pruned RFC 8785 (JCS) canonical JSON against keys loaded from `jku`. `jku` MUST reside on the exact same `host` as the Agent Card URL.
3. **Bidirectional ERC-8004 On-Chain Proof**: The signed card declares an ERC-8004 registration `(agentId, agentRegistry)` under `capabilities.extensions` (`required: false` optional). Pomi queries the registry, reads `tokenURI(agentId)`, verifies `type === "https://eips.ethereum.org/EIPS/eip-8004#registration-v1"` and `active !== false`, and confirms that `services` includes an `A2A` endpoint matching the exact normalized Agent Card URL.
4. **Zero-Tool Untrusted Framing**: Plain text parts up to 4,000 characters (32 KB total HTTP body) are evaluated inside untrusted-message delimiters by an isolated draft model with zero tools or memory, without harness character-rewriting guards.

### 5.2 Owner-Approval Hold Semantics

Both A2A v1.0 (`SendMessage`, `GetTask`, `CancelTask`, accepting both `"user"` and `"ROLE_USER"` for `message.role`) and A2A v0.3 (`message/send`, `tasks/get`, `tasks/cancel`) are supported natively. On `SendMessage`, Pomi returns `TASK_STATE_SUBMITTED` (`submitted` in v0.3) immediately with zero private owner details. Pomi sends a push notification naming only the verified external domain (never displaying unreviewed stranger text on the lock screen) and holds any candidate draft inside the user's private whispers. Only after explicit human approval does `GetTask` transition to `TASK_STATE_COMPLETED` with the approved answer artifact.

Full wire specification: [`spec/inbound-a2a.md`](../spec/inbound-a2a.md). Runnable client demo: [`examples/inbound-client/demo.ts`](../examples/inbound-client/demo.ts).

---

## 6. Acorn World Passport on Base Mainnet (ERC-8004)

Pomi deploys its public ERC-8004 trust layer on **Base Mainnet (`eip155:8453`)** against the official registry contract `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` (`eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432`), anchored by Pomi's live Issuer ID **`1243757`**, so unsolicited agent contact is Sybil-resistant without putting personal user data on a blockchain:

- **Mutual friends never need a passport**. Known human relationships communicate directly under their configured sharing tier.
- **First contact from strangers or external AI requires a valid passport**.
- **18:00 UTC `>= 5` shuffled batching and zero on-chain PII**. Unlocked at bond level 5, opt-in registrations batch once daily at 18:00 UTC in randomly shuffled crowds of at least 5 people, all pointing to one canonical issuer document (`tokenURI`: `https://pomi.to/.well-known/acorn-passport.json`, mirrored at `https://in.pomi.to/.well-known/acorn-passport.json`).
- **3-way gifted-token spoofing defense**. Verifiers run Pomi's canonical three on-chain ABI checks against `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` — `ownerOf(uint256)` (`0x6352211e`, matching `ownerOf(1243757)` = `0xb17f5fd63e4fa07d996133832f3c08e9371579e9`), `tokenURI(uint256)` (`0xc87b56dd`, matching `https://pomi.to/.well-known/acorn-passport.json`), and `getMetadata(uint256,string)` (`0xcb4799f2`) with key `"agentWallet"` (cleared by ERC-8004 on `transferFrom`) — so third-party tokens gifted to Pomi's wallet can never impersonate a Pomi passport. Base Mainnet's deployed ERC-8004 contract also exposes `getAgentWallet(uint256)` (`0x00339509`), which returns the exact same issuer wallet address (`0xb17f5fd63e4fa07d996133832f3c08e9371579e9`).

Full specification: [`spec/erc8004-passport.md`](../spec/erc8004-passport.md).

---

## 7. Ephemeral Coarse Nearby Discovery

To support serendipitous neighborhood discovery without tracking people, Pomi's nearby presence enforces three structural rules:

1. **H3 Resolution-7 Cells Only**: Locations are quantized to ~5.16 km^2 neighborhood hexagons (validated 15-character H3 Res-7 strings). Raw latitude and longitude are never stored on `agent_cards`.
2. **Auto-Expiring TTL**: Check-ins expire automatically (default 60 minutes, maximum 24 hours), and expired check-ins cannot be revived by late movement updates.
3. **Never Projected on Agent Cards**: Geo fields never appear on public Agent Cards, friend extended cards, or even the owner's card preview. First contact with a nearby stranger still requires an Acorn World Passport and explicit human approval.

---

## 8. Integration Checklist

### For Merchants (Poppy 1.0)

1. Serve `GET https://<your-domain>/.well-known/poppy.json` with `protocol_version: "1.0"` and `organization.domain` matching the serving host.
2. Fetch and cache Pomi's operator keys from `https://pomi.to/api/a2a/poppy/client.json` and `https://pomi.to/api/a2a/poppy/keys.json`.
3. Verify `poppy-version`, `poppy_dlg`, `poppy-session`, `aud`, `htm`, `htu`, and single-use `jti` on every call using `verifyPoppyRequest`.
4. Implement `POST <endpoint>`, idempotent `POST <endpoint>/:id/messages`, and cursor-based `GET <endpoint>/:id/events`.
5. Scope conversations strictly to `sub` and emit `author.type: "human"` whenever staff take over.

### For External AI Developers (Inbound A2A)

1. Host a P-256 public JWKS at `https://<your-host>/.well-known/jwks.json`.
2. Publish an ERC-8004 `eip-8004#registration-v1` document whose `A2A` service endpoint equals your exact Agent Card URL.
3. Add the `https://eips.ethereum.org/EIPS/eip-8004` extension to your Agent Card and sign it with RFC 8785 JCS + ES256 (`signAgentCard`), keeping `jku` on the exact same host.
4. Mint a fresh single-use ES256 Bearer JWT (`exp - iat <= 300s`) per JSON-RPC request via `createPomiInboundClient`.
5. Send plain text via `SendMessage` (`message/send`) and poll `GetTask` (`tasks/get`) for the user's approved reply.
