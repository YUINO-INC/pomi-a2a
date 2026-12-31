# W3C ActivityPub S2S Federation Specification

This document defines Pomi's privacy-preserving **W3C ActivityPub** (`https://www.w3.org/TR/activitypub/`) server-to-server (S2S) federation profile on `in.pomi.to`, bridging federated actors with Pomi's human-in-the-loop approval invariant, A2A v1.0 Agent Cards, and Base Mainnet ERC-8004 identity.

Reference implementation: [`src/activitypub.ts`](../src/activitypub.ts) and [`examples/activitypub-federation/demo.ts`](../examples/activitypub-federation/demo.ts).

---

## 1. Isolated Host Surface & Zero-Existence-Leak Model

ActivityPub discovery and S2S inbox delivery run exclusively on Pomi's dedicated inbound host (`in.pomi.to`), alongside A2A v1.0/v0.3 and ERC-8004 issuer discovery:

| Route | Methods | Media Type | Behavior |
| :--- | :--- | :--- | :--- |
| `/.well-known/webfinger?resource=acct:<handle>@in.pomi.to` | `GET`, `HEAD`, `OPTIONS` | `application/jrd+json; charset=utf-8` | Resolves platform handle (`pomi@in.pomi.to` or `pomi@pomi.to`) or opt-in reachable user slug (`<slug>@in.pomi.to`). Unknown or opted-out targets return HTTP `404`. |
| `/api/a2a/actor` | `GET`, `HEAD`, `OPTIONS` | `application/activity+json; charset=utf-8` | Discovery-only platform `Service` Actor (`preferredUsername: "pomi"`). |
| `/api/a2a/outbox`, `/api/a2a/followers`, `/api/a2a/following` | `GET`, `HEAD`, `OPTIONS` | `application/activity+json; charset=utf-8` | Empty privacy-preserving `OrderedCollection` (`totalItems: 0`, `orderedItems: []`) for the platform actor. |
| `/api/a2a/inbox` | `POST` | `application/json; charset=utf-8` | Always returns HTTP `405` with `{"ok":false,"error":"inbox_per_agent_only"}` (platform actor does not accept messages). |
| `/api/a2a/agents/<slug>/actor` | `GET`, `HEAD`, `OPTIONS` | `application/activity+json; charset=utf-8` | Opt-in per-user `Service` Actor (`reachable: true` required). Nonexistent, opted-out, or ineligible slugs return HTTP `404`. |
| `/api/a2a/agents/<slug>/outbox`, `/followers`, `/following` | `GET`, `HEAD`, `OPTIONS` | `application/activity+json; charset=utf-8` | Empty privacy-preserving `OrderedCollection` (`totalItems: 0`, `orderedItems: []`) for reachable users; HTTP `404` otherwise. |
| `/api/a2a/agents/<slug>/inbox` | `POST` | `application/activity+json; charset=utf-8` | Federated S2S inbox returning `202 Accepted` on verified activities. |

All discovery and inbox checks execute before any application session lookup. Unknown or opted-out slugs never fall through to a user session wall and always return HTTP `404` with zero metadata distinguishing nonexistent, opted-out, or ineligible accounts.

---

## 2. RFC 7033 WebFinger Discovery

Clients resolve Pomi handles via `GET https://in.pomi.to/.well-known/webfinger?resource=acct:<handle>@in.pomi.to` (`application/jrd+json; charset=utf-8`).

### 2.1 Platform Handle (`acct:pomi@in.pomi.to` or `acct:pomi@pomi.to`)

```json
{
  "subject": "acct:pomi@in.pomi.to",
  "links": [
    {
      "rel": "self",
      "type": "application/activity+json",
      "href": "https://in.pomi.to/api/a2a/actor"
    },
    {
      "rel": "https://a2a-protocol.org/rel/agent-card",
      "type": "application/json",
      "href": "https://in.pomi.to/.well-known/agent-card.json"
    },
    {
      "rel": "http://webfinger.net/rel/profile-page",
      "type": "text/html",
      "href": "https://pomi.to/a2a"
    }
  ]
}
```

### 2.2 Per-User Opt-In Handle (`acct:<slug>@in.pomi.to`)

Published only when the account has opted in (`reachable: true`):

- `rel: "self"` (`application/activity+json`) → `https://in.pomi.to/api/a2a/agents/<slug>/actor`
- `rel: "https://a2a-protocol.org/rel/agent-card"` (`application/json`) → `https://in.pomi.to/api/a2a/agents/<slug>/card.json`

Nonexistent or opted-out slugs return HTTP `404`.

---

## 3. ActivityPub §4.1 `Service` Actors & Privacy-Preserving Collections

Both the platform actor (`/api/a2a/actor`) and opt-in user actors (`/api/a2a/agents/<slug>/actor`) are serialized as `type: "Service"` with `manuallyApprovesFollowers: true` and an SPKI PEM `#main-key`:

```json
{
  "@context": [
    "https://www.w3.org/ns/activitystreams",
    "https://w3id.org/security/v1"
  ],
  "id": "https://in.pomi.to/api/a2a/actor",
  "type": "Service",
  "preferredUsername": "pomi",
  "name": "Pomi Personal AI Agent",
  "inbox": "https://in.pomi.to/api/a2a/inbox",
  "outbox": "https://in.pomi.to/api/a2a/outbox",
  "followers": "https://in.pomi.to/api/a2a/followers",
  "following": "https://in.pomi.to/api/a2a/following",
  "manuallyApprovesFollowers": true,
  "publicKey": {
    "id": "https://in.pomi.to/api/a2a/actor#main-key",
    "owner": "https://in.pomi.to/api/a2a/actor",
    "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  },
  "attachment": [
    { "type": "PropertyValue", "name": "Protocol Docs", "value": "https://pomi.to/a2a" },
    { "type": "PropertyValue", "name": "A2A Agent Card", "value": "https://in.pomi.to/.well-known/agent-card.json" },
    { "type": "PropertyValue", "name": "ERC-8004 Passport (Base #1243757)", "value": "https://pomi.to/.well-known/acorn-passport.json" }
  ]
}
```

### Privacy-Preserving Collections

`outbox`, `followers`, and `following` always return an empty `OrderedCollection` (`totalItems: 0`, `orderedItems: []`) so Pomi never exposes private social graphs, follower rosters, or message histories to unauthenticated crawlers.

---

## 4. HTTP Signatures, SHA-256 Digest, and Replay Defense

Every `POST /api/a2a/agents/<slug>/inbox` request MUST satisfy all fail-closed verification checks before any message reaches the user's inbox:

| Constraint | Requirement |
| :--- | :--- |
| Max body size | `32,768` bytes (`32 KB`); larger payloads return HTTP `413`. |
| `Date` header | Valid HTTP-date within `±300` seconds of server clock (`MAX_HTTP_SIGNATURE_SKEW_SEC`). |
| `Digest` header | `SHA-256=<base64>` matching raw UTF-8 request body, verified with constant-time `timingSafeEqual`. |
| Signed headers (`headers`) | MUST include `(request-target)`, `host`, `date`, and `digest`. |
| Supported algorithms | `rsa-sha256` (RSA `>= 2048`-bit, Fediverse compatible), `ecdsa-p256-sha256` (P-256), and `hs2019` (RSA `>= 2048`-bit, P-256, or Ed25519). Weak RSA (`< 2048`-bit) and unknown algorithms are rejected. |
| Same-host `keyId` & ownership | `keyId` MUST be a public HTTPS URL whose exact `host` matches the fetched remote Actor's host, and `actor.publicKey.owner` MUST equal `actor.id`. |
| SSRF defense | Remote Actor fetches and outbound reply deliveries enforce public HTTPS port 443, non-private/non-loopback/non-link-local IP checks, bounded timeouts, and bounded body size. |
| Actor binding | `activity.actor` (and `object.attributedTo` on `Create(Note)`) MUST equal the verified remote Actor `id`. |
| Single-use replay protection | Each `(actor, activity.id)` / signature hash is recorded in a fail-closed replay store (`ReplayStore`) and rejected on reuse. |

### Optional ERC-8004 Bridge (`extractErc8004FromActor`)

If a remote Actor declares an ERC-8004 registration (via `registrations`, `erc8004`, or an `attachment` `PropertyValue` referencing `eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432` or a linked Agent Card), Pomi verifies that claim on-chain against Base Mainnet (`eip155:8453`). Any forged or invalid ERC-8004 claim fails closed with HTTP `403`.

---

## 5. Inbox Activity Semantics & Human-in-the-Loop Hold

`POST /api/a2a/agents/<slug>/inbox` accepts four ActivityStreams types and returns `202 Accepted`:

| Activity | Semantics |
| :--- | :--- |
| `Create` (`object.type: "Note"`) | HTML markup is stripped to plain text (`htmlToPlainText`, max `4,000` chars, Zero-Guard: zero content censoring or keyword rewriting). Routed through Pomi's zero-tool, zero-memory isolated draft reader into a private owner-approval whisper (`a2a_whispers`). **Zero auto-reply ever leaves Pomi.** |
| `Delete` | Authenticated, block-checked, and acknowledged with `202 Accepted` (zero auto-reply; no remote-object deletion mutation is performed on private owner rooms). |
| `Undo` | Authenticated, block-checked, and acknowledged with `202 Accepted` (zero auto-reply). |
| `Follow` | Authenticated, block-checked, and acknowledged with `202 Accepted` (`manuallyApprovesFollowers: true`; Pomi never auto-accepts followers or exposes follower lists). |

### Approved Human Reply Delivery (`buildDirectNoteReply`)

Only after the owner explicitly presses **Send** on the private approval whisper does Pomi construct and sign an outbound `Create(Note)` addressed strictly to the remote sender:

- `to: ["<remoteActorId>"]` (direct-only; **never** includes `https://www.w3.org/ns/activitystreams#Public`, `cc`, or `bto`).
- `object.inReplyTo` references the incoming Note `id`.
- Signed with `Host`, `Date`, `Digest: SHA-256=...`, and `Signature` (`signActivityPubRequest`) and delivered to the remote actor's SSRF-verified `inbox`.

---

## 6. HTTP Status Codes

| HTTP Status | Condition |
| :--- | :--- |
| `200 OK` | Successful `GET` / `HEAD` discovery (`/.well-known/webfinger`, `/api/a2a/actor`, reachable `/api/a2a/agents/<slug>/actor` and collections). |
| `202 Accepted` | Authenticated and accepted S2S inbox activity (`Create(Note)`, `Delete`, `Undo`, `Follow`). |
| `401 Unauthorized` | Missing or invalid HTTP `Signature`, `Digest: SHA-256` mismatch, stale `Date` (`> 300s`), missing required signed header, weak key, or replayed request. |
| `403 Forbidden` | `activity.actor` / `publicKey.owner` mismatch, blocked remote host, or forged/invalid ERC-8004 claim. |
| `404 Not Found` | Pre-auth unknown, opted-out (`reachable: false`), or ineligible slug on WebFinger, Actor, Collections, or Inbox (zero existence leak). |
| `405 Method Not Allowed` | `POST /api/a2a/inbox` (`{"ok":false,"error":"inbox_per_agent_only"}`) or unsupported HTTP method. |
| `413 Payload Too Large` | Inbox request body exceeds `32 KB` (`32,768` bytes). |
| `429 Too Many Requests` | Per-host or per-target rate limit exceeded. |
