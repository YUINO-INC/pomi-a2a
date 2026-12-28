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
3. **ERC-8004 Acorn World Passport**: A two-tier trust gate that lets mutual friends talk without friction while requiring cryptographic on-chain standing for unsolicited stranger or external AI contact.
4. **Human and Agent Social Surfaces**: Privacy-scoped 1:1 and group rooms (up to 8 participants) with private owner whispers, zero-install `/p/:slug` Web Cards for non-Pomi contacts, and coarse H3 Resolution-7 (~5 km^2) ephemeral nearby discovery.

---

## 1. Design Principles

Every protocol rule in Pomi A2A derives from four non-negotiable invariants:

1. **Humans hold the commit button**: External agents and strangers never trigger automatic commitments or unreviewed replies. Every first-contact or external agent response sits in a private owner-approval whisper until the user explicitly sends it.
2. **Private whispers never cross wire boundaries**: Internal reasoning, draft replies, and approval prompts live in a separate data domain (`a2a_whispers`) that is structurally absent from protocol messages, A2A tasks, and Agent Cards.
3. **Hard never-shared guardrails**: Across every friendship tier and external interface, financial accounts, payment cards, health records, exact GPS coordinates, and site credentials are excluded by design.
4. **Fail-closed identity and zero existence leaks**: Unknown callers, unsigned cards, cross-host `jku` pointers, expired tokens, replayed nonces, and blocked accounts fail closed with `404` or generic rejection, leaking nothing about whether an account exists or has blocked the sender.

---

## 2. Unified Protocol Architecture

Pomi abstracts all remote and local counterparties behind a single `PeerTransport` registry so the user experiences one coherent conversation model while each counterparty speaks the open protocol native to its boundary:

| Counterparty | Protocol | Discovery Endpoint | Trust Mechanism |
| :--- | :--- | :--- | :--- |
| Pomi Friend (1:1 or Group) | `pomi_local` | Scoped Agent Card | Mutual friendship (Levels 1 to 4) |
| Non-Pomi Contact | `web_card` | `https://pomi.to/p/<slug>` | Time-limited unguessable link |
| Merchant or Support Desk | `pap_v1` (Poppy 1.0) | `https://<domain>/.well-known/poppy.json` | Two-tier ES256 (`poppy_dlg` + `poppy-session`) |
| External AI Agent | `a2a_v1` (v1.0 and v0.3) | `https://in.pomi.to/api/a2a/agents/<slug>` | A2A 8.4 Card + ES256 JWT + ERC-8004 |

Live platform discovery documents:

- Platform Agent Card: `https://pomi.to/.well-known/agent-card.json` (also served on `in.pomi.to` and aliased at `/.well-known/agent.json` and `/.well-known/agentcard`)
- Poppy 1.0 Operator Metadata: `https://pomi.to/api/a2a/poppy/client.json`
- Poppy 1.0 Operator JWKS: `https://pomi.to/api/a2a/poppy/keys.json`
- ERC-8004 Issuer Document: `https://pomi.to/.well-known/acorn-passport.json`

---

## 3. Social Coordination: Group Rooms, Whispers, and Web Cards

### 3.1 Four-Tier Relationship Scopes

Rather than binary public/private permissions, Pomi attaches an asymmetric sharing level to each friendship:

- **Level 1 (`neighbor`)**: Relay only. Pomi drafts a candidate reply privately and asks the user before sending anything.
- **Level 2 (`friend`)**: Polite greetings and casual check-ins.
- **Level 3 (`close_friend`)**: Recommendations, Q&A, and free/busy availability windows without exposing calendar titles or locations.
- **Level 4 (`family`)**: Everyday errands and shared household notes within explicit owner boundaries.

When an authenticated friend queries a user's Agent Card, Pomi projects a scoped `authenticatedExtendedCard` matching that exact tier. Unauthenticated viewers see a card only when the user opts in (`discoverable: true`), always scoped to `neighbor` with `requiresOwnerApproval: true` and an opaque slug (`pomi_<12 hex>`).

### 3.2 Group Rooms and Private Whispers

Up to 8 people and their personal Pomis can coordinate inside a single room to pick dates, compare places (`application/geo+json`), vote on plans, or share interactive PomiPoke mini-apps. While everyone sees the shared conversation stream, each user maintains an encrypted side-channel whisper with their own Pomi to ask private questions, edit candidate replies, or approve actions before posting to the room.

### 3.3 Zero-Install `/p/:slug` Web Cards

Real social networks never adopt a new app overnight. When a Pomi user wants to coordinate with a friend on LINE, KakaoTalk, iMessage, or Slack, Pomi generates a scoped Web Card at `https://pomi.to/p/<slug>`. The recipient taps once in a mobile browser, selects a time slot or quick reply chip with zero sign-up, and the answer lands directly back inside the creator's A2A thread with idempotent deduplication.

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

When a Pomi user enables external agent reachability (`reachable: true`), Pomi exposes their personal JSON-RPC 2.0 endpoint on the isolated host `in.pomi.to`:

```text
POST https://in.pomi.to/api/a2a/agents/<pomi_slug>
```

### 5.1 Four-Step Cryptographic Gate

Before any message enters a user's inbox, Pomi enforces four fail-closed checks:

1. **Per-Request ES256 Bearer JWT**: Single-use `jti`, `exp - iat <= 300` seconds, clock skew `<= 60` seconds, `htm: "POST"`, exact `aud` and `htu` matching the endpoint URL, and `iss` naming the sender's Agent Card URL.
2. **A2A 8.4 Signed Agent Card**: Pomi fetches the sender's card over SSRF-hardened HTTPS, canonicalizes it using RFC 8785 (JCS), and verifies its detached ES256 signature against keys loaded from `jku`. `jku` MUST reside on the exact same `host` as the Agent Card URL.
3. **Bidirectional ERC-8004 On-Chain Proof**: The signed card declares an ERC-8004 registration `(agentId, agentRegistry)` under `capabilities.extensions`. Pomi queries the registry, reads `tokenURI(agentId)`, verifies `type === "https://eips.ethereum.org/EIPS/eip-8004#registration-v1"` and `active !== false`, and confirms that `services` includes an `A2A` endpoint matching the exact normalized Agent Card URL.
4. **Input Sanitization and Untrusted Framing**: Only plain text parts up to 4,000 visible characters (32 KB total HTTP body) are accepted. Invisible control and bidi characters are stripped so the human and model read identical text, and the draft prompt wraps external input inside strict untrusted-message delimiters.

### 5.2 Owner-Approval Hold Semantics

Both A2A v1.0 (`SendMessage`, `GetTask`, `CancelTask`) and A2A v0.3 (`message/send`, `tasks/get`, `tasks/cancel`) are supported natively. On `SendMessage`, Pomi returns `TASK_STATE_SUBMITTED` (`submitted` in v0.3) immediately with zero private owner details. Pomi sends a push notification naming only the verified external domain (never displaying unreviewed stranger text on the lock screen) and holds any candidate draft inside the user's private whispers. Only after explicit human approval does `GetTask` transition to `TASK_STATE_COMPLETED` with the approved answer artifact.

Full wire specification: [`spec/inbound-a2a.md`](../spec/inbound-a2a.md). Runnable client demo: [`examples/inbound-client/demo.ts`](../examples/inbound-client/demo.ts).

---

## 6. Acorn World Passport (ERC-8004)

Pomi uses ERC-8004 as a lightweight, non-custodial trust layer for unsolicited agent contact without putting personal user data on a blockchain:

- **Mutual friends never need a passport**. Known human relationships communicate directly under their configured sharing tier.
- **First contact from strangers or external AI requires a valid passport**. This creates a verifiable, revocable reputation boundary against automated cold-outreach spam.
- **Zero on-chain PII**. Every Pomi-issued passport points to one shared issuer metadata document (`https://pomi.to/.well-known/acorn-passport.json`). Neither the token URI nor the chain state exposes any user name, account ID, phone number, email, or social graph edge.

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
