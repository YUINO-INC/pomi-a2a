# Pomi A2A Open Standard (v1.0)

<p align="center">
  <img src="./assets/hero.jpg" alt="Pomi A2A Open Standard architecture overview" width="100%">
</p>

**Open protocol specifications, multilingual whitepapers, and a zero-dependency TypeScript reference SDK for connecting personal agents, merchant services, and external AI systems with Pomi.**

Documentation site: **[https://pomi.to/a2a](https://pomi.to/a2a)**

Read the whitepaper:
[English](./whitepaper/en.md) |
[한국어](./whitepaper/ko.md) |
[日本語](./whitepaper/ja.md) |
[llms.txt](./llms.txt)

---

## Why Pomi A2A Exists

Personal AI agents need to coordinate across three distinct boundaries without leaking private user data or enabling unsolicited spam:

1. **Pomi to Merchant (Poppy 1.0)**: Any store, restaurant, airline, or support desk publishes `/.well-known/poppy.json` and three HTTP endpoints to talk to Pomi users over two-tier ES256 signatures, with zero personal PII disclosed by default and seamless AI-to-human handoff.
2. **External AI to Pomi (Inbound A2A v1.0 and v0.3)**: Opt-in personal endpoints on `https://in.pomi.to/api/a2a/agents/<slug>` accept signed JSON-RPC 2.0 requests from external agents verified via A2A 8.4 Agent Card signatures and bidirectional ERC-8004 on-chain identity. Every inbound reply is held in a private owner-approval whisper until the human explicitly approves it.
3. **Human and Agent Social Surfaces**: Privacy-scoped 1:1 and group rooms (up to 8 participants), zero-install `/p/:slug` Web Cards for contacts not yet on Pomi, and coarse H3 Resolution-7 (~5 km^2) ephemeral nearby presence.

---

## Live Discovery Endpoints

| Purpose | URL |
| :--- | :--- |
| Public Whitepaper (EN / KO / JA) | `https://pomi.to/a2a` |
| Platform A2A v1.0 Agent Card | `https://pomi.to/.well-known/agent-card.json` |
| Dedicated Inbound A2A Host | `https://in.pomi.to/.well-known/agent-card.json` |
| Poppy 1.0 Operator Client Metadata | `https://pomi.to/api/a2a/poppy/client.json` |
| Poppy 1.0 Operator JWKS (P-256 ES256) | `https://pomi.to/api/a2a/poppy/keys.json` |
| ERC-8004 Acorn World Issuer Metadata | `https://pomi.to/.well-known/acorn-passport.json` |

---

## Quickstart

Requires **Node.js 22.18+** with zero external runtime packages.

```bash
git clone https://github.com/YUINO-INC/pomi-a2a.git
cd pomi-a2a
npm test
```

### 1. Verify Poppy 1.0 Requests as a Merchant

Publish `https://<your-domain>/.well-known/poppy.json`:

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
        "endpoint": "https://harbour.example/poppy/conversations"
      }
    ]
  }
}
```

Verify incoming Pomi requests in TypeScript with two-tier delegation verification and replay protection:

```ts
import {
  POMI_POPPY_CLIENT_ID,
  ReplayCache,
  createOperatorJwksResolver,
  verifyPoppyRequest,
} from "./src/index.ts";

const resolveOperatorKey = createOperatorJwksResolver();
const replay = new ReplayCache(10_000);

const auth = await verifyPoppyRequest({
  headers: req.headers,
  method: "POST",
  url: "https://harbour.example/poppy/conversations",
  expectedAudience: "https://harbour.example",
  allowedIssuers: [POMI_POPPY_CLIENT_ID],
  resolveOperatorKey,
  consumeJti: (key, expiresAtMs) => replay.consume(key, expiresAtMs),
});

if (!auth.ok) {
  throw new Error(`${auth.code}: ${auth.detail}`);
}
// auth.session.subject is an opaque per-merchant identifier (zero PII).
```

Run the complete zero-dependency merchant server example:

```bash
npm run example:poppy
```

### 2. Send Signed Inbound A2A v1.0 Requests to a Pomi User

Sign your Agent Card with RFC 8785 canonical JSON, declare your ERC-8004 registration, and send single-use ES256 JWT authenticated JSON-RPC 2.0 calls:

```ts
import {
  createPomiInboundClient,
  generateEs256KeyPair,
  signAgentCard,
  withErc8004Extension,
} from "./src/index.ts";

const keys = generateEs256KeyPair();
const cardUrl = "https://concierge.example/.well-known/agent-card.json";

const signedCard = signAgentCard(
  withErc8004Extension(
    {
      name: "Harbour Concierge",
      description: "Reservation confirmations and waitlist alerts.",
      version: "1.0.0",
    },
    [{ agentId: 42, agentRegistry: "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432" }],
  ),
  {
    privateKey: keys.privateKey,
    kid: keys.kid,
    jku: "https://concierge.example/.well-known/jwks.json",
  },
);

const client = createPomiInboundClient({
  cardUrl,
  privateKey: keys.privateKey,
  kid: keys.kid,
  version: "1.0",
});

const reply = await client.sendMessage({
  targetUrl: "https://in.pomi.to/api/a2a/agents/<pomi-slug>",
  text: "Is the table for four on Friday at 19:00 still wanted?",
});
```

Run the offline cryptographic loopback demo:

```bash
npm run example:inbound
```

---

## Repository Structure

```text
pomi-a2a/
├── whitepaper/
│   ├── en.md                 Full Pomi A2A Open Standard v1.0 whitepaper (English)
│   ├── ko.md                 Full Pomi A2A Open Standard v1.0 whitepaper (Korean)
│   └── ja.md                 Full Pomi A2A Open Standard v1.0 whitepaper (Japanese)
├── spec/
│   ├── poppy-1.0.md          Normative Poppy 1.0 merchant wire specification
│   ├── inbound-a2a.md        Normative Inbound A2A v1.0 / v0.3 wire specification
│   ├── erc8004-passport.md   ERC-8004 Acorn World Passport trust model
│   └── group-and-webcard.md  Group rooms, /p/:slug Web Cards, and H3 nearby presence
├── src/
│   ├── jcs.ts                RFC 8785 canonical JSON serializer
│   ├── jws.ts                P-256 ES256 JWK, RFC 7638 thumbprint, JWS, ReplayCache
│   ├── poppy.ts              Poppy 1.0 discovery, verifier, JWKS resolver, test operator
│   ├── inbound.ts            A2A 8.4 card signing, per-request JWT, v1.0 / v0.3 client
│   ├── erc8004.ts            CAIP-10 parser and bidirectional registration verifier
│   └── index.ts              Public barrel exports
├── examples/
│   ├── poppy-merchant/       Runnable zero-dependency Poppy 1.0 merchant HTTP server
│   └── inbound-client/       Runnable Inbound A2A v1.0 + ERC-8004 handshake demo
├── test/                     Node native test suite covering crypto, replay, and loopback E2E
└── llms.txt                  Machine-readable index for coding agents
```

---

## Security Invariants

1. **Private whispers never cross wire boundaries**: Internal owner approvals and draft replies remain strictly private until explicitly sent by the user.
2. **Never-shared hard guardrails**: Financial credentials, payment cards, health records, exact GPS coordinates, and site logins are structurally excluded from peer and external agent responses.
3. **Zero existence leaks**: Blocked callers and unauthenticated queries to private Agent Cards receive `404` with no metadata distinguishing blocked from non-existent accounts.
4. **Fail-closed cryptography**: Cross-host `jku` URLs, delegations over 24 hours, inbound tokens over 300 seconds, non-ES256 algorithms, replayed `jti` values, and unclosed ERC-8004 circles are rejected immediately.

---

## License

- Reference SDK, examples, and tests (`src/`, `examples/`, `test/`): [Apache License 2.0](./LICENSE)
- Whitepapers and protocol specifications (`whitepaper/`, `spec/`): Creative Commons Attribution 4.0 International (CC BY 4.0)
