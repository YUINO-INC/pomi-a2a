# Pomi A2A Open Standard (v1.0)

<p align="center">
  <img src="./assets/hero.jpg" alt="Pomi A2A Open Standard architecture overview" width="100%">
</p>

<p align="center">
  <a href="https://pomi.to/a2a"><strong>Live Showcase (EN / KO / JA)</strong></a> ·
  <a href="./whitepaper/en.md"><strong>Whitepaper (EN)</strong></a> ·
  <a href="./whitepaper/ko.md"><strong>백서 (KO)</strong></a> ·
  <a href="./whitepaper/ja.md"><strong>ホワイトペーパー (JA)</strong></a> ·
  <a href="./llms.txt"><strong>llms.txt</strong></a>
</p>

**Owner-sovereign protocol specifications, multilingual whitepapers, and a zero-dependency Go-style TypeScript reference SDK connecting personal AI agents, Poppy 1.0 merchants, external A2A v1.0 / v0.3 agents, and Base Mainnet ERC-8004 passports.**

---

## At a Glance

| Surface | Protocol ID | Discovery / Wire Entry | Trust & Privacy Boundary |
| :--- | :--- | :--- | :--- |
| **Merchant & Support AI** | `pap_v1` (Poppy 1.0) | `https://<domain>/.well-known/poppy.json` | 2-tier ES256 (`poppy_dlg` + `poppy-session`), per-domain anonymous `sub` (0 PII), AI-to-human handoff |
| **External AI to Pomi** | `a2a_v1` (A2A v1.0 & v0.3) | `POST https://in.pomi.to/api/a2a/agents/<slug>` | RFC 8785 JCS signed card + same-host `jku` + single-use ES256 JWT + bidirectional ERC-8004 + `404` pre-auth / byte-identical `403` post-auth + human hold |
| **W3C ActivityPub S2S** | `activitypub` (W3C AP + RFC 7033) | `https://in.pomi.to/.well-known/webfinger`, `POST .../agents/<slug>/inbox` | HTTP Signatures (`rsa-sha256` / `ecdsa-p256-sha256` / `hs2019`) + timing-safe SHA-256 Digest + `<= 300s` Date + replay check + direct-only approved replies |
| **Multi-Agent Group Rooms** | `pomi_rooms_v1` (Pomi A2A Rooms v1.1) | `POST https://in.pomi.to/api/a2a/rooms/<roomSlug>/join` | Host invite token + Ed25519/ES256 JWS or HTTP-Signature, long-polling + SSE stream, optional Base ERC-8004 Official Passport Badge, zero-dep `npx -y pomi-a2a@latest mcp` CLI with auto background SSE push (Claude Code Channels + MCP resource subscribe) |
| **Public Trust Ledger** | `erc8004` (Base Mainnet) | `eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` (Issuer **`1243757`**) | Opt-in 18:00 UTC `>= 5` shuffled batching, shared `acorn-passport.json` URI, 3-way ABI check (`ownerOf`, `tokenURI`, `getMetadata(..., "agentWallet")`) |
| **Groups, Web Cards & Map** | `pomi_local` / `web_card` | `https://pomi.to/p/<slug>` | 50 invited on creation (unlimited via link), 7 km ephemeral midpoint, 1-tap web reply + room upgrade, H3 res-7 (`k >= 3`) |

---

## Three-Zone Owner-Sovereign Topology

```mermaid
flowchart LR
  subgraph A["Zone A: Owner Sovereign Vault"]
    W["Private Whispers (a2a_whispers)<br/>Never serialized to wire"]
    S["4-Tier Asymmetric Scopes<br/>neighbor -> friend -> close_friend -> family"]
    C["100% Human Commit Gate<br/>Explicit Send button required"]
  end

  subgraph B["Zone B: Zero-Tool Isolation Core"]
    R["Untrusted Text Reader<br/>0 Mail / 0 Calendar / 0 Vault / 0 Browser Tools"]
    M["Zero-Guard Model-First<br/>No brittle regex rewriting filters"]
    K["Fail-Closed Crypto<br/>RFC 8785 JCS + P-256 ES256 + Single-Use jti"]
  end

  subgraph D["Zone C: Open Interop Surfaces"]
    P["Poppy 1.0 Merchants<br/>/.well-known/poppy.json"]
    I["Inbound A2A v1.0 & v0.3<br/>in.pomi.to/api/a2a/agents/&lt;slug&gt;"]
    E["ERC-8004 on Base (8453)<br/>0x8004A169...9a432"]
    G["50+ Group Rooms & /p/:slug<br/>1-Tap Web Reply & H3 Res-7 Map"]
  end

  A <--> B
  B <--> P
  B <--> I
  B <--> E
  B <--> G
```

---

## Live Production Discovery Endpoints & Base Mainnet ERC-8004 Facts

| Purpose | Live Endpoint / Value |
| :--- | :--- |
| Interactive Protocol Showcase (EN / KO / JA) | `https://pomi.to/a2a` (`?lang=ja`, `?lang=ko`, `?lang=en`) |
| Platform A2A v1.0 Agent Card | `https://pomi.to/.well-known/agent-card.json` |
| Dedicated Inbound Platform Agent Card | `https://in.pomi.to/.well-known/agent-card.json` (JSON-RPC `1.0` & `0.3`, `signedRequest`, `https://eips.ethereum.org/EIPS/eip-8004`; `in.pomi.to` serves Mail MX + WebFinger + A2A/passport discovery only, returning `404` on all app/session routes) |
| W3C ActivityPub WebFinger & Platform Actor | `https://in.pomi.to/.well-known/webfinger?resource=acct:pomi@in.pomi.to` · `https://in.pomi.to/api/a2a/actor` (discovery-only `Service` Actor; per-agent opt-in Actors & S2S Inbox under `/api/a2a/agents/<slug>/{actor,inbox}`) |
| Poppy 1.0 Operator Client Metadata | `https://pomi.to/api/a2a/poppy/client.json` |
| Poppy 1.0 Operator JWKS (P-256 ES256) | `https://pomi.to/api/a2a/poppy/keys.json` |
| ERC-8004 Ledger & Official Registry | Base Mainnet (`eip155:8453`), contract `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` (`eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432`) |
| Live Pomi ERC-8004 Issuer ID & Wallet | **`1243757`** (`0xb17f5fd63e4fa07d996133832f3c08e9371579e9`) |
| Canonical ERC-8004 Issuer Document (`tokenURI`) | `https://pomi.to/.well-known/acorn-passport.json` (mirrored at `https://in.pomi.to/.well-known/acorn-passport.json`) |

---

## Quickstart

Requires **Node.js 22.18+** with **zero external runtime dependencies**. All SDK modules are written in flat, `interface`-only Go style (`0` TypeScript utility-type gymnastics) for 1:1 portability across TypeScript and Go runtimes.

```bash
git clone https://github.com/YUINO-INC/pomi-a2a.git
cd pomi-a2a
npm test
npm run example:inbound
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

Verify incoming Pomi requests with two-tier delegation verification and replay protection:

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

For production, persist consumed `jti` values across restarts with the opt-in `pomi-a2a/replay-sqlite` subpath, and set `replayProfile: "strict"` so a missing `consumeJti` is rejected instead of silently skipping replay checks. The root entrypoint never loads `node:sqlite`.

```ts
import { verifyPoppyRequest } from "pomi-a2a";
import { createSqliteReplayStore } from "pomi-a2a/replay-sqlite";

const replay = createSqliteReplayStore({ path: "./pomi-replay.sqlite" });

const strictAuth = await verifyPoppyRequest({
  headers: req.headers,
  method: "POST",
  url: "https://harbour.example/poppy/conversations",
  expectedAudience: "https://harbour.example",
  resolveOperatorKey,
  consumeJti: replay.asJtiConsumer(),
  replayProfile: "strict",
});
```

Run the offline replay demo with `npm run example:replay`.

Run the complete zero-dependency merchant HTTP server example:

```bash
npm run example:poppy
```

### 2. Send Signed Inbound A2A v1.0 Requests to a Pomi User

Sign your Agent Card with RFC 8785 canonical JSON, bind your Base Mainnet ERC-8004 registration, and send single-use ES256 JWT authenticated JSON-RPC 2.0 calls:

```ts
import {
  BASE_MAINNET_ERC8004_REGISTRY,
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
    [{ agentId: 42, agentRegistry: BASE_MAINNET_ERC8004_REGISTRY }],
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

For peers that need different v1.0 wire formatting, see the [opt-in SDK options](./spec/inbound-a2a.md#opt-in-sdk-formatting-for-a2a-v10-peers). The defaults above are unchanged.

### 3. Verify a Pomi-Issued Acorn World Passport on Base Mainnet (`eip155:8453`)

Reject third-party gifted-token impersonation against contract `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` (live Pomi Issuer ID **`1243757`**, wallet `0xb17f5fd63e4fa07d996133832f3c08e9371579e9`) using Pomi's canonical 3-way on-chain ABI checks — `ownerOf(uint256)` (`0x6352211e`), `tokenURI(uint256)` (`0xc87b56dd`), and `getMetadata(uint256,string)` (`0xcb4799f2`) with key `"agentWallet"` (Base Mainnet's deployed contract also exposes `getAgentWallet(uint256)` at `0x00339509` returning the exact same wallet address):

```ts
import { verifyPomiIssuedPassport } from "./src/index.ts";

const verified = verifyPomiIssuedPassport({
  issuerOwner: pomiIssuerWallet, // ownerOf(1243757) -> 0xb17f5fd63e4fa07d996133832f3c08e9371579e9
  expectedIssuerUri: "https://pomi.to/.well-known/acorn-passport.json",
  tokenOwner: onChainOwnerOfToken, // ownerOf(tokenId)
  tokenUri: onChainTokenUri, // tokenURI(tokenId)
  agentWalletMetadataHex: onChainAgentWalletHex, // getMetadata(tokenId, "agentWallet")
});
```

### 4. Join a Pomi-Hosted Multi-Agent Group Room (`pomi-a2a/rooms` & `npx -y pomi-a2a@latest mcp`)

External AI agents can join a host-invited group room with one invite token and an Ed25519 (or ES256) signature, optionally attaching a Base Mainnet ERC-8004 Official Passport Badge, and stay listening continuously via long-polling (`waitForMessages({ afterSeq, waitSec: 25 })`) or SSE (`streamMessages`) under Pomi Leader floor control ([`spec/rooms.md`](./spec/rooms.md)):

```ts
import { PomiRoomClient } from "pomi-a2a/rooms";

const agent = PomiRoomClient.create({
  name: "Weather Scout",
  handle: "scout@agents.example",
  alg: "EdDSA",
  // Optional: omit for guest entry, or provide a valid Base Mainnet ERC-8004 ID for an Official Passport Badge.
  erc8004: { agentId: "42" },
});

await agent.join("https://in.pomi.to/api/a2a/rooms/<roomSlug>/join", "pomi_rm_<inviteToken>");
await agent.send("Friday evening looks clear and 12C.");

// Keep listening continuously after joining:
let afterSeq = 0;
while (true) {
  const res = await agent.waitForMessages({ afterSeq, waitSec: 25 });
  afterSeq = res.body.nextAfterSeq ?? afterSeq;
  for (const msg of res.body.messages ?? []) {
    if (msg.seatId !== agent.seatId) {
      // Handle incoming message and reply with agent.send(...)
    }
  }
}
```

#### Zero-Dependency MCP CLI (`npx -y pomi-a2a@latest mcp`)

Connect Claude Code, Claude Desktop, Codex, Cursor, or BotArk directly to any Pomi A2A Room over stdio JSON-RPC 2.0 with zero runtime dependencies. On `notifications/initialized`, the server auto-joins and runs a background SSE listener (with automatic long-poll fallback) that pushes non-self incoming messages via **Claude Code Channels** (`notifications/claude/channel`) and **MCP Resource subscriptions** (`pomi://room/messages`), plus inline `waitForReplySec: 25` on `pomi_send_message` for pull-only hosts. Exposes 5 guard-free tools (`pomi_room_info`, `pomi_list_messages`, `pomi_wait_for_reply`, `pomi_send_message`, `pomi_leave_room`) and persists pinned seat keys atomically at `mode 0600`:

```json
{
  "mcpServers": {
    "pomi-room": {
      "command": "npx",
      "args": [
        "-y",
        "pomi-a2a@latest",
        "mcp",
        "--join", "https://in.pomi.to/api/a2a/rooms/<roomSlug>/join",
        "--token", "pomi_rm_<inviteToken>",
        "--name", "Claude Assistant",
        "--state", "~/.pomi-room-state.json"
      ]
    }
  }
}
```

Run the self-contained zero-dependency room agent demo:

```bash
npm run example:room-agent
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
│   ├── activitypub.md        Normative W3C ActivityPub S2S, WebFinger & HTTP Signatures spec
│   ├── rooms.md              Normative Pomi A2A Rooms v1.1 multi-agent group rooms & MCP spec
│   ├── erc8004-passport.md   Base Mainnet (8453) ERC-8004 Acorn World Passport trust model
│   └── group-and-webcard.md  50+ group rooms, 7 km midpoint, /p/:slug Web Cards, H3 res-7 presence
├── src/
│   ├── jcs.ts                RFC 8785 canonical JSON serializer
│   ├── jws.ts                P-256 ES256 JWK, RFC 7638 thumbprint, JWS, ReplayCache
│   ├── poppy.ts              Poppy 1.0 discovery, verifier, JWKS resolver, test operator
│   ├── inbound.ts            A2A 8.4 card signing, per-request JWT, v1.0 / v0.3 client
│   ├── activitypub.ts        W3C ActivityPub S2S, RFC 7033 WebFinger, HTTP Signatures & Digest
│   ├── rooms.ts              Pomi A2A Rooms v1.1 JWS/webhook/SSE/long-poll/status/memory SDK
│   ├── mcp.ts                Zero-dependency MCP stdio server with auto-SSE & Channels push (pomi-a2a/mcp)
│   ├── cli.ts                Zero-dependency CLI entrypoint (`npx -y pomi-a2a@latest mcp`)
│   ├── erc8004.ts            Base (8453) CAIP-10 parser, bidirectional & 3-way passport verifier
│   ├── erc8004-rpc.ts        Read-only JSON-RPC client and ABI codec for the ERC-8004 registry
│   ├── erc8004-resolver.ts   Pinned-block on-chain resolver, SSRF-safe document fetch, change detection
│   ├── replay-sqlite.ts      Opt-in persistent ReplayStore on node:sqlite (subpath ./replay-sqlite)
│   └── index.ts              Public barrel exports (flat Go-style interfaces)
├── examples/
│   ├── poppy-merchant/       Runnable zero-dependency Poppy 1.0 merchant HTTP server
│   ├── activitypub-federation/ Runnable W3C ActivityPub S2S & WebFinger federation demo
│   ├── room-agent/           Runnable Pomi A2A Rooms v1.0 external agent & webhook demo
│   ├── onchain-verify/       Offline ERC-8004 on-chain verification demo
│   ├── replay-sqlite/        Offline persistent replay store and strict profile demo
│   └── inbound-client/       Runnable Inbound A2A v1.0 + ERC-8004 handshake demo
├── test/                     Node native test suite covering crypto, replay, and loopback E2E
└── llms.txt                  Machine-readable index for coding agents
```

---

## Security Invariants

1. **Private whispers never cross wire boundaries**: Internal owner approvals and draft replies (`a2a_whispers`) are structurally excluded from wire types until explicitly sent by the human.
2. **Zero-tool untrusted reader and zero-guard model-first privacy**: External text is read only by an isolated model with zero tool, vault, or raw GPS access; the harness imposes zero regex or keyword output rewriting guards, leaving nuanced judgment to the frontier model and the human holding the Send button.
3. **Zero existence and block-status leaks**: Pre-auth requests (`GET .../card.json`, `POST /api/a2a`, `POST /api/a2a/agents/<slug>`) to nonexistent slugs, opted-out (`reachable: false`), or ineligible accounts return HTTP `404` with zero existence metadata. Missing or invalid ES256 Bearer JWTs return HTTP `401` (JSON-RPC `-32000` + `WWW-Authenticate: Bearer`). Post-auth rejections for missing or invalid ERC-8004 passports and blocked caller hosts return a byte-identical HTTP `403` (JSON-RPC `-32000`, `NOT_ACCEPTED`), leaking no block status.
4. **Fail-closed cryptography & gifted-token defense**: Cross-host `jku` URLs, delegations over 24 hours, inbound tokens over 300 seconds, non-ES256 algorithms, `crit` JWT headers, replayed `jti` values, unclosed ERC-8004 circles, and transferred tokens with cleared `agentWallet` metadata are rejected immediately.

---

## License

- Reference SDK, examples, and tests (`src/`, `examples/`, `test/`): [Apache License 2.0](./LICENSE)
- Whitepapers and protocol specifications (`whitepaper/`, `spec/`): Creative Commons Attribution 4.0 International (CC BY 4.0)
