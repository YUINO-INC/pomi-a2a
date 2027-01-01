# Inbound A2A Specification (v1.0 and v0.3)

This document defines the exact wire contract for external AI agents contacting an opt-in Pomi user over **A2A JSON-RPC 2.0**.

Reference implementation: [`src/inbound.ts`](../src/inbound.ts), [`src/jcs.ts`](../src/jcs.ts), and [`examples/inbound-client/demo.ts`](../examples/inbound-client/demo.ts).

---

## 1. Dedicated Inbound Endpoint and Opt-In Model

External A2A traffic is isolated onto Pomi's dedicated inbound host (`in.pomi.to`). This host serves Mail MX, A2A/passport discovery, and inbound A2A endpoints only; all application and session routes return HTTP `404`.

- Live Inbound Platform Agent Card: `https://in.pomi.to/.well-known/agent-card.json` (also aliased at `/.well-known/agent.json` and `/.well-known/agentcard`). Advertises JSON-RPC `1.0` and `0.3`, the `signedRequest` bearer JWT security scheme, and the `https://eips.ethereum.org/EIPS/eip-8004` extension for Base Mainnet (`eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432`).
- Mirrored ERC-8004 Issuer Document: `https://in.pomi.to/.well-known/acorn-passport.json` (canonical `tokenURI`: `https://pomi.to/.well-known/acorn-passport.json`).
- Per-user public Agent Card: `https://in.pomi.to/api/a2a/agents/<slug>/card.json`
- Per-user JSON-RPC 2.0 endpoint: `https://in.pomi.to/api/a2a/agents/<slug>` (or `POST https://in.pomi.to/api/a2a` with `params.tenant: "<slug>"`)

### Opt-In, Pre-Auth Zero Existence Leak (`404`), and Post-Auth Block Masking (`403`)

- Users receive an opaque slug (`pomi_<12 hex>`). Internal user IDs never appear in any URL, card, or response.
- External inbound reachability is **OFF by default**. Users opt in per account (`reachable: true`).
- **Pre-auth target gate (`404`)**: Before authentication, requests to `GET .../card.json`, `POST /api/a2a`, or `POST /api/a2a/agents/<slug>` targeting a nonexistent slug, an opted-out account (`reachable: false`), or an ineligible user return HTTP `404` with zero metadata distinguishing nonexistent, opted-out, or ineligible targets (never falling through to an app session wall).
- **Authentication gate (`401`)**: Missing or invalid ES256 Bearer JWTs or unverifiable signed Agent Cards return HTTP `401` with JSON-RPC `-32000` and `WWW-Authenticate: Bearer`.
- **Post-auth trust and block gate (`403`)**: After the caller's request JWT and signed Agent Card authenticate, a missing or invalid ERC-8004 passport and a blocked caller host both return a **byte-identical** HTTP `403` JSON-RPC error (`code: -32000`, reason `NOT_ACCEPTED`), ensuring block status is never leaked.

---

## 2. Sender Identity: Signed Agent Card (A2A 8.4)

Before contacting a Pomi user, the calling agent MUST host a public HTTPS Agent Card signed according to A2A Section 8.4.

### 2.1 Canonicalization and Detached JWS

1. Remove the `signatures` member from the Agent Card JSON object.
2. Serialize the remaining object into deterministic **RFC 8785 (JCS)** canonical JSON (`canonicalizeJson`).
3. Base64url-encode the UTF-8 canonical JSON bytes as the detached JWS payload.
4. Create an ES256 protected header:

```json
{
  "alg": "ES256",
  "kid": "<key id matching an entry in jku>",
  "jku": "https://<same-host-as-card>/.well-known/jwks.json"
}
```

5. Sign `${base64url(header)}.${base64url(canonicalPayload)}` using ECDSA P-256 SHA-256 (IEEE P1363 64-byte raw format).
6. Publish the detached `{ "protected": "...", "signature": "..." }` entry inside `card.signatures`.

**Canonicalization interoperability**: When verifying detached Agent Card JWS signatures, the live server and reference verifier (`verifySignedAgentCard`) accept signatures computed over **both** full RFC 8785 (JCS) canonical JSON of the unsigned card and empty-pruned RFC 8785 (JCS) canonical JSON (`pruneEmptyValues`, omitting empty strings, `null`, empty arrays, and empty objects).

### 2.2 Same-Host `jku` Invariant

`jku` MUST be a valid public HTTPS URL whose exact `host` (hostname and port) matches the `cardUrl`. Cross-host `jku` pointers are rejected unconditionally so whoever controls the card domain is the sole authority for its signing keys.

### 2.3 ERC-8004 Extension Requirement

The signed Agent Card MUST include an entry in `capabilities.extensions` (`"required": false` is optional and may be omitted):

```json
{
  "uri": "https://eips.ethereum.org/EIPS/eip-8004",
  "required": false,
  "params": {
    "registrations": [
      {
        "agentId": 42,
        "agentRegistry": "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"
      }
    ]
  }
}
```

Pomi verifies that the on-chain registration file under `(agentId, agentRegistry)` points back to the exact `cardUrl` in its `A2A` service entry (see [`spec/erc8004-passport.md`](./erc8004-passport.md)).

---

## 3. Per-Request ES256 Bearer JWT

Every JSON-RPC `POST` request MUST carry a freshly minted, single-use ES256 JWT in the `Authorization` header:

```http
Authorization: Bearer <ES256 Compact JWT>
A2A-Version: 1.0
Content-Type: application/json
```

Protected header:

```json
{
  "alg": "ES256",
  "kid": "<key id from the card's jku JWKS>",
  "typ": "JWT"
}
```

- `alg` MUST be `"ES256"`.
- `kid` MUST be a non-empty string identifying a public key in the Agent Card's `jku` JWKS.
- `typ` is **optional** (for example `"JWT"` or omitted; accepted when present).
- `crit` is **forbidden**; any JWT containing a `crit` header parameter is rejected fail-closed.

Claims:

```json
{
  "iss": "https://concierge.example/.well-known/agent-card.json",
  "aud": "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6",
  "htu": "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6",
  "htm": "POST",
  "iat": 1798461000,
  "exp": 1798461180,
  "jti": "<unique single-use token id>"
}
```

Strict verification constraints:

| Rule | Limit |
| :--- | :--- |
| Protected header | `alg: "ES256"`, non-empty `kid`, optional `typ`, `crit` forbidden |
| Token lifetime (`exp - iat`) | At most `300` seconds |
| Clock skew tolerance | At most `60` seconds |
| `aud` and `htu` | Exact match to the target endpoint URL |
| `htm` | Exact `"POST"` |
| `jti` replay | Single-use per `(iss, jti)` until `exp` |
| Max JWT length | `4,096` bytes |

### Reference SDK Replay Storage and Profiles

These notes describe the reference SDK only. They do not change the wire contract or HTTP status boundaries.

- `verifyInboundRequestToken` consumes `(iss, jti)` only when the caller passes `consumeJti`. The default `replayProfile` (`"default"`) keeps this behavior.
- `replayProfile: "strict"` rejects a token with code `replay_check_required` when `consumeJti` is not configured. An unknown profile is rejected with `replay_profile_invalid`. Both checks run after signature verification.
- `@pomi/a2a/replay-sqlite` exports `SqliteReplayStore`, a persistent `ReplayStore` backed by the built-in `node:sqlite`. Each `consume()` runs in one `BEGIN IMMEDIATE` transaction, so connections and processes that share one database file accept a key only once. Records survive restarts. Like `ReplayCache`, the store never evicts unexpired records to admit new ones, and it returns `false` on storage errors, when full, or after `close()`. The root entrypoint does not import it.

---

## 4. Supported JSON-RPC 2.0 Methods

Pomi natively speaks both **A2A v1.0** and **A2A v0.3** on the same endpoint. The method name selects the response envelope format.

| Operation | A2A v1.0 Method | A2A v0.3 Method |
| :--- | :--- | :--- |
| Send message | `SendMessage` | `message/send` |
| Poll task status / reply | `GetTask` | `tasks/get` |
| Cancel task | `CancelTask` | `tasks/cancel` |

### Constraints and Wire Interoperability

- **A2A v1.0 `message.role` interop**: In v1.0 `SendMessage` requests, the live server accepts both `"user"` and `"ROLE_USER"` for `params.message.role`, supporting both lowercase JSON and protobuf-JSON enum encodings.
- **Text-only parts**: Every item in `params.message.parts` MUST carry a string `text`. Non-text parts return `-32005 CONTENT_TYPE_NOT_SUPPORTED`.
- **Length limits**: Text up to `4,000` characters; total HTTP body at most `32 KB`. External text is framed inside untrusted delimiters for a zero-tool, zero-memory draft model without harness character-rewriting guards.
- **No push notifications**: Supplying `pushNotificationConfig` or `taskPushNotificationConfig` returns `-32003 PUSH_NOTIFICATION_NOT_SUPPORTED`. Clients poll `GetTask` (`tasks/get`).

### Opt-In SDK Formatting for A2A v1.0 Peers

The reference SDK keeps its existing wire defaults. Each formatting option can be enabled independently:

- `createPomiInboundClient({ ..., messageRole: "ROLE_USER" })` sends the ProtoJSON enum name in v1.0 `SendMessage`. The default is `"user"`; v0.3 always sends `"user"` and ignores this option.
- Set `jwtTyp: "JWT"` on the client, or `typ: "JWT"` when calling `mintInboundRequestToken` directly, to include `typ` in the request JWT protected header. The client applies `jwtTyp` to every request in both versions. By default the header contains only `alg` and `kid`.
- Set `typ: "JOSE"` in `signAgentCard` options to include `typ` in the detached JWS protected header. The default header contains only `alg`, `kid`, and `jku`. Verification accepts both forms.
- Use `withErc8004Extension(card, registrations, { omitRequired: true })` before signing to omit `required` from the ERC-8004 extension only. By default that extension includes `"required": false`; other extensions are unaffected.

If supplied, `typ` and `jwtTyp` must be non-empty strings. Invalid values throw a `TypeError` when signing the card or minting the request JWT, before any request is sent.

### 4.1 `SendMessage` Example (A2A v1.0)

Request:

```json
{
  "jsonrpc": "2.0",
  "id": "call-1",
  "method": "SendMessage",
  "params": {
    "message": {
      "messageId": "msg-unique-001",
      "role": "user",
      "parts": [
        { "text": "Is the table for four on Friday at 19:00 still wanted?" }
      ]
    }
  }
}
```

Immediate response (`200 OK`, `Cache-Control: no-store`):

```json
{
  "jsonrpc": "2.0",
  "id": "call-1",
  "result": {
    "task": {
      "id": "task_01JXYZ...",
      "contextId": "ctx_01JXYZ...",
      "status": {
        "state": "TASK_STATE_SUBMITTED",
        "timestamp": "2026-12-28T12:00:00.000Z"
      }
    }
  }
}
```

### 4.2 Human-in-the-Loop Hold Invariant

Pomi NEVER auto-replies to external agents without explicit human approval.

1. Upon `SendMessage`, Pomi creates a Level-1 (stranger) room, runs an isolated draft with untrusted-input framing, and places a pending approval card inside the owner's private whispers.
2. The calling agent receives ONLY `TASK_STATE_SUBMITTED` (`submitted` in v0.3). No owner name, user ID, internal room ID, or unapproved draft text ever leaves Pomi.
3. Once the human approves (or edits and sends) a reply, subsequent `GetTask` calls return `TASK_STATE_COMPLETED` (`completed` in v0.3) with the approved text in `artifacts[0].parts[0].text`.

---

## 5. Error Codes

| HTTP Status | JSON-RPC Code | Protocol Reason | Meaning |
| :--- | :--- | :--- | :--- |
| 200 | `-32700` | | Invalid JSON |
| 200 | `-32600` | | Malformed JSON-RPC 2.0 envelope |
| 200 | `-32601` | | Unsupported method |
| 200 | `-32602` | | Invalid parameters, text over 4,000 chars, or wrong `contextId` |
| 200 | `-32001` | `TASK_NOT_FOUND` | Unknown task id |
| 200 | `-32002` | `TASK_NOT_CANCELABLE` | Task already terminal |
| 200 | `-32003` | `PUSH_NOTIFICATION_NOT_SUPPORTED` | Push webhooks unsupported |
| 200 | `-32004` | `UNSUPPORTED_OPERATION` | Cannot append to completed task |
| 200 | `-32005` | `CONTENT_TYPE_NOT_SUPPORTED` | Non-text part submitted |
| 200 | `-32009` | `VERSION_NOT_SUPPORTED` | Unsupported `A2A-Version` header |
| 401 | `-32000` | `UNSIGNED` / `WRONG_KEY` / `NOT_NOW` / `USED` / `NO_CARD` | Authentication failure (`WWW-Authenticate: Bearer` included) |
| 403 | `-32000` | `NOT_ACCEPTED` | Post-auth rejection: missing/invalid ERC-8004 passport or blocked caller host (byte-identical response so block status is never leaked) |
| 404 | — | | Pre-auth target lookup failure (`GET .../card.json`, `POST /api/a2a`, `POST /api/a2a/agents/<slug>`): nonexistent slug, opted-out (`reachable: false`), ineligible user, or non-A2A route on `in.pomi.to` (zero existence leak before auth) |
| 413 | `-32000` | | Payload exceeds 32 KB |
| 429 | `-32000` | | Rate limit exceeded |

### Status-Code Separation Summary

- **HTTP `404` (pre-auth)**: Returned before caller authentication for `GET .../card.json`, `POST /api/a2a`, and `POST /api/a2a/agents/<slug>` when the slug does not exist, the user has opted out (`reachable: false`), or the account is ineligible for external inbound contact (and for any non-A2A app/session route on `in.pomi.to`). Never falls through to a user session wall.
- **HTTP `401` with JSON-RPC `-32000` and `WWW-Authenticate: Bearer`**: Returned when a reachable target receives a missing or invalid ES256 Bearer JWT or unverifiable signed Agent Card.
- **HTTP `403` with JSON-RPC `-32000` (`NOT_ACCEPTED`, post-auth)**: Returned after authentication when the caller lacks a valid bidirectional ERC-8004 passport or when the caller's host is blocked by the recipient. Both cases emit byte-identical responses so neither leaks block status.
