# Poppy 1.0 Merchant Integration Specification

This document defines the exact wire contract Pomi uses when a personal agent initiates and conducts conversations with a merchant AI or support desk over **Poppy 1.0 (Personal Agent Protocol)**.

Reference implementation: [`src/poppy.ts`](../src/poppy.ts) and [`examples/poppy-merchant/server.ts`](../examples/poppy-merchant/server.ts).

---

## 1. Merchant Discovery (`/.well-known/poppy.json`)

To accept conversations from Pomi users, a merchant serves a public JSON document over HTTPS at `https://<domain>/.well-known/poppy.json`.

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

### Discovery Rules

1. **Redirects**: Up to 3 HTTPS redirects are followed. The final response MUST be served at exact path `/.well-known/poppy.json` with no query string.
2. **Host Binding**: `organization.domain` MUST match the exact host that served the final `/.well-known/poppy.json` response (case-insensitive).
3. **Protocol Major Version**: `protocol_version` MUST have major version `1` (for example `"1.0"`). Optional `supported_versions` entries on the same host are checked for the highest supported `1.x` minor version.
4. **Public Access Selection**: `agent.protocols` MUST include an entry with `type: "poppy"` where `access !== "signed_in"` and `endpoint` is a valid public HTTPS URL.
5. **Audience Identifier (`aud`)**:
   - If the merchant does not serve `/.well-known/oauth-protected-resource`, the merchant identifier (`aud`) is `https://<domain>`.
   - If the merchant declares an OAuth authorization server via `/.well-known/oauth-protected-resource` (and optionally `auth.issuer`), the issuer metadata at `/.well-known/oauth-authorization-server` MUST list `https://<domain>` in `protected_resources`.

---

## 2. Two-Tier Cryptographic Authentication

Every request from Pomi carries two HTTP headers:

```http
poppy-version: 1.0
poppy-session: <ES256 Compact JWT>
```

Pomi publishes its operator metadata and public key set at:

- Client metadata (`client_id`): `https://pomi.to/api/a2a/poppy/client.json`
- Public JWKS (`jwks_uri`): `https://pomi.to/api/a2a/poppy/keys.json`

### Layer A: Operator Delegation JWT (`poppy_dlg`)

Embedded inside the protected header of `poppy-session`. Signed by the operator's signing key (`ES256` P-256 or `PS384` RSA-PSS; Pomi signs with its P-256 `ES256` key). Contains zero user or merchant identifiers.

Protected header (example for `ES256`; `PS384` is also valid per Poppy 1.0 §5.2):

```json
{
  "alg": "ES256",
  "typ": "poppy-delegation+jwt",
  "kid": "<RFC 7638 thumbprint or key id of operator key>"
}
```

Claims:

```json
{
  "iss": "https://pomi.to/api/a2a/poppy/client.json",
  "cnf": {
    "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }
  },
  "iat": 1798459200,
  "exp": 1798480800,
  "jti": "<128-bit random id>"
}
```

Validation requirements:

- `alg` MUST be `ES256` (P-256 ECDSA, IEEE P1363 raw 64-byte signature) or `PS384` (RSA-PSS with SHA-384, MGF1-SHA-384, 48-byte salt, and >= 2048-bit RSA modulus) with no `crit` header. Per Poppy 1.0 §5.2, Companies MUST accept delegations signed with either `ES256` or `PS384` (other conforming Personal Agents may use `PS384`, including the §10.7 RSA blind-signing path).
- `exp - iat` MUST be positive and at most `86400` seconds (24 hours). Pomi rotates delegated keys every 6 hours with hour-floored `iat`.
- Signature MUST verify against the public key matching `kid` in the operator's `jwks_uri` (which may publish P-256 EC and/or >= 2048-bit RSA signing keys), strictly enforcing that the resolved key type matches `alg` (`EC` P-256 for `ES256`; `RSA` >= 2048-bit for `PS384`).

### Layer B: Per-Request Session JWT (`poppy-session`)

Signed by the ephemeral delegated private key whose public half is bound in `poppy_dlg.cnf.jwk`.

Protected header:

```json
{
  "alg": "ES256",
  "typ": "poppy-session+jwt",
  "kid": "<RFC 7638 thumbprint of cnf.jwk>",
  "poppy_dlg": "<Layer A compact JWT>"
}
```

Claims:

```json
{
  "iss": "https://pomi.to/api/a2a/poppy/client.json",
  "aud": "https://harbour.example",
  "sid": "<ephemeral session id>",
  "sub": "<opaque per-merchant pseudonymous user id>",
  "htm": "POST",
  "htu": "https://agent.harbour.example/poppy/conversations",
  "iat": 1798461023,
  "jti": "<128-bit single-use request id>"
}
```

Validation requirements:

1. `alg` MUST be `ES256` (per Poppy 1.0 §5.2, the per-request Session JWT stays `ES256`-only and MUST NOT accept `PS384`) with no `crit` header.
2. `kid` MUST equal the RFC 7638 SHA-256 thumbprint of `poppy_dlg.cnf.jwk`.
3. Signature MUST verify against `poppy_dlg.cnf.jwk`.
4. `iss` MUST match `poppy_dlg.iss`.
5. `aud` MUST equal the merchant's verified identifier.
6. `htm` MUST equal the HTTP method (`GET` or `POST`).
7. `htu` MUST equal `${origin}${pathname}` of the request URL (excluding query parameters).
8. `iat` MUST be within the allowed replay window (recommended: max age 300 seconds, clock skew 60 seconds).
9. `(iss, jti)` MUST be rejected if seen before within the replay window.

Reference SDK note (no wire change): `verifyPoppyRequest` consumes `(iss, jti)` only when `consumeJti` is passed. With `replayProfile: "strict"`, a request without `consumeJti` is rejected with `replay_check_required`, and an unknown profile is rejected with `replay_profile_invalid`. The opt-in `@pomi/a2a/replay-sqlite` subpath provides a persistent `SqliteReplayStore` whose `asJtiConsumer()` can be passed as `consumeJti`.

### Zero-PII Subject Isolation

`sub` is a stable, opaque, per-merchant pseudonymous identifier generated by Pomi. It reveals no name, email, phone number, or cross-merchant tracking identifier. Merchants MUST scope conversation access strictly to `sub` so no other subject can read or post to a conversation.

---

## 3. Conversation HTTP Endpoints

Let `<endpoint>` be the URL declared in `/.well-known/poppy.json`.

### 3.1 Start Conversation

`POST <endpoint>`

Request body:

```json
{
  "id": "req_01JXYZ...",
  "message": {
    "author": { "type": "agent" },
    "text": "Do you have a table for four this Friday around 19:00?",
    "context": { "locale": "en" }
  }
}
```

Response (`200 OK`):

```json
{
  "conversation_id": "conv_9f2a4c..."
}
```

### 3.2 Send Follow-Up Message

`POST <endpoint>/:conversation_id/messages`

Request body has the same shape as Start Conversation (`context` optional).

Idempotency contract:

- Repeating the same `id` with identical `text` MUST succeed idempotently without duplicating the turn.
- Reusing an existing `id` with different `text` MUST return `409 Conflict` with `{ "error": "request_id_conflict" }`.

### 3.3 Poll Conversation Events

`GET <endpoint>/:conversation_id/events?cursor=<cursor>&wait=<seconds>`

- `cursor` (optional): Last seen event identifier (`^[A-Za-z0-9_-]{1,256}$`).
- `wait` (optional): Long-poll wait duration in seconds (`0` for immediate return; Pomi sends `wait=25` during active polling).

Response (`200 OK`):

```json
{
  "events": [
    {
      "id": "ev_2",
      "type": "message",
      "message": {
        "role": "assistant",
        "author": { "type": "agent", "name": "Harbour Bistro" },
        "text": "We have seats open at 19:00 and 20:30."
      }
    }
  ],
  "cursor": "ev_2",
  "has_more": false,
  "working": false,
  "responder": "agent",
  "handoff": "none",
  "closed": false
}
```

Supported event `type` values:

| `type` | Fields | Meaning |
| :--- | :--- | :--- |
| `message` | `message.role` (`assistant` or `user`), `message.author.type` (`agent` or `human`), `message.author.name`, `message.text`, optional `message.id` | Assistant reply or echoed user message (`message.id` acknowledges receipt). |
| `state` | `handoff` (`none`, `requested`, `connected`), `closed` (boolean) | Handoff or closure state transition. |
| `authorization` | none | Merchant requests user sign-in to proceed. |
| `user_requested` | none | Merchant asks to involve the human user directly. |

### 3.4 Human Handoff

When a live staff member takes over the thread, set `author.type: "human"`, populate `author.name`, and set top-level `responder: "human"` and `handoff: "connected"`. Pomi automatically updates the conversation badge so the user always knows whether an AI or a human is replying.

---

## 4. Standard Error Codes

Return JSON `{ "error": "<code>" }` with `4xx` HTTP status:

| Error Code | Typical HTTP Status | Pomi Behavior |
| :--- | :--- | :--- |
| `request_id_conflict` | 409 | Stops retrying the conflicting request id. |
| `conversation_closed` / `conversation_not_found` | 404 / 409 | Marks conversation closed. |
| `invalid_cursor` / `cursor_expired` | 400 / 410 | Resets cursor position. |
| `session_ended` | 400 | Rotates delegated session key and retries once automatically. |
| `version_unsupported` | 400 | Stops using incompatible protocol version. |
| `invalid_session` / `invalid_request` | 400 / 401 | Rejects request without silent retry. |
| `429 Too Many Requests` (+ `Retry-After`) | 429 | Backs off and retries safely using the same `id`. |
