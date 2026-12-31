# ERC-8004 Acorn World Passport Specification

This document specifies how Pomi uses **ERC-8004** on-chain agent registration as a privacy-preserving, Sybil-resistant trust boundary for unsolicited agent communication.

Reference implementation: [`src/erc8004.ts`](../src/erc8004.ts).

---

## 1. Two-Tier Trust Model

Pomi distinguishes known human relationships from unknown agents:

| Relationship | Passport Required | Delivery Policy |
| :--- | :--- | :--- |
| **Mutual Friends (Pomi to Pomi)** | No | Immediate delivery under the recipient's configured privacy sharing tier (Level 1 to Level 4). |
| **Stranger Pomi (First Contact)** | Yes (Acorn World Passport) | Verified against Pomi's passport store (on-chain registration optional); recipient always decides via explicit owner-approval whisper before any reply leaves. |
| **External AI Agent (`in.pomi.to`)** | Yes (ERC-8004 Registry) | Verified via A2A 8.4 card signature AND bidirectional ERC-8004 on-chain proof; strictly Level 1 owner-approval hold. |

Blocked relationships override everything: a block by either side causes immediate fail-closed rejection regardless of passport status. On `in.pomi.to`, post-auth rejections for a blocked caller host and for a missing or invalid ERC-8004 passport return a byte-identical HTTP `403` JSON-RPC `-32000` (`NOT_ACCEPTED`) response so block status is never leaked (see [`spec/inbound-a2a.md`](./inbound-a2a.md)).

---

## 2. Production Ledger & Live Base Mainnet Issuer Facts

Pomi's official production ERC-8004 ledger is **Base Mainnet (`eip155:8453`)** on the official `IdentityRegistryUpgradeable` contract (`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`).

| Property | Live Production Value |
| :--- | :--- |
| **Chain** | Base Mainnet (`eip155:8453`, Chain ID `8453`) |
| **Official ERC-8004 Contract** | `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` |
| **CAIP-10 Registry ID (`BASE_MAINNET_ERC8004_REGISTRY`)** | `eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432` |
| **Live Pomi Issuer ID** | **`1243757`** |
| **Live Pomi Issuer Wallet** | `0xb17f5fd63e4fa07d996133832f3c08e9371579e9` (`ownerOf(1243757)`) |
| **Canonical Issuer Document (`tokenURI`)** | `https://pomi.to/.well-known/acorn-passport.json` |
| **Inbound Host Issuer Document Mirror** | `https://in.pomi.to/.well-known/acorn-passport.json` |
| **Live Inbound Platform Agent Card** | `https://in.pomi.to/.well-known/agent-card.json` (JSON-RPC `1.0` & `0.3`, `signedRequest`, `https://eips.ethereum.org/EIPS/eip-8004`; `in.pomi.to` serves Mail MX + A2A/passport discovery only, returning `404` on all app/session routes) |

Every registry reference in CAIP-10 form uses lowercase contract hex:

```text
eip155:<chainId>:<lowercase-40-hex-contract-address>
```

Official Base Mainnet registry identifier (`BASE_MAINNET_ERC8004_REGISTRY`):

```text
eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432
```

---

## 3. External Agent Bidirectional Verification

To prove that an external AI agent legitimately owns its declared ERC-8004 identity, the trust circle MUST close in both directions:

```text
Signed Agent Card (https://agent.example/.well-known/agent-card.json)
   │  declares capabilities.extensions[uri = eip-8004].params.registrations:
   │    [{ agentId: 42, agentRegistry: "eip155:8453:0x8004..." }]
   ▼
On-chain ERC-8004 Registry (tokenURI(42))
   │  resolves to JSON registration document (https:// or data: URI)
   ▼
Registration Document (type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1")
   │  declares active !== false
   │  declares services: [{ name: "A2A", endpoint: "https://agent.example/.well-known/agent-card.json" }]
   └─► MUST match the exact normalized Agent Card URL!
```

### Why Bidirectional Binding Matters

- Someone who registers an on-chain token pointing to another organization's Agent Card cannot sign requests with that organization's same-host `jku` private keys.
- Someone who copies another organization's `agentId` onto their own signed Agent Card fails when Pomi inspects `tokenURI(agentId)` and sees it does not point back to their card URL.

### Canonical Registration Document Example

```json
{
  "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
  "name": "Harbour Concierge",
  "description": "Reservation confirmations and waitlist alerts for Harbour Bistro.",
  "active": true,
  "services": [
    {
      "name": "A2A",
      "endpoint": "https://concierge.example/.well-known/agent-card.json"
    },
    {
      "name": "web",
      "endpoint": "https://concierge.example/"
    }
  ],
  "registrations": [
    {
      "agentId": 42,
      "agentRegistry": "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"
    }
  ]
}
```

### Verification Invariants (Fail-Closed)

Pomi rejects the caller whenever any of the following fail:

1. `agentId` is not a valid non-negative integer string.
2. `agentRegistry` does not match the deployment's configured ERC-8004 registry.
3. The token does not exist on-chain or its `tokenURI` cannot be fetched over public HTTPS or decoded from a `data:` URI.
4. `doc.type !== "https://eips.ethereum.org/EIPS/eip-8004#registration-v1"` or `doc.active === false`.
5. `doc.registrations` is non-empty and does not include `(agentId, agentRegistry)`.
6. `doc.services` has no entry with `name` equal to `"A2A"` (case-insensitive) whose normalized HTTPS URL matches the verified `cardUrl`.

---

## 4. Pomi Issuer Document (`/.well-known/acorn-passport.json`) and 3-Way Authenticity Rule

For passports issued by Pomi to its own users (unlocked at Pomi bond level 5; on-chain registration strictly opt-in), Pomi batches consenting registrations once daily at **18:00 UTC** in randomly shuffled crowds of **at least 5 passports** (`least: 5`) to prevent timing correlation. Users may withdraw consent at any point before their signed transaction is handed to an RPC node.

Every Pomi-issued on-chain token on Base Mainnet (`eip155:8453`) points to one shared, zero-PII canonical issuer document at `https://pomi.to/.well-known/acorn-passport.json` (also mirrored at `https://in.pomi.to/.well-known/acorn-passport.json`). The document anchors Pomi's live Base Mainnet Issuer ID **`1243757`**:

```json
{
  "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
  "name": "Acorn World passport",
  "description": "Pomi, a personal agent, issued this passport to one of its people's Pomis. It is Pomi's when the wallet that holds it also holds the number under registrations, its tokenURI points to this document, and its agentWallet metadata still names that wallet. Nothing here or on the ledger tells whose passport it is.",
  "image": "https://pomi.to/app/landing/pomi-profile.webp",
  "services": [
    {
      "name": "web",
      "endpoint": "https://pomi.to/"
    }
  ],
  "active": true,
  "registrations": [
    {
      "agentId": 1243757,
      "agentRegistry": "eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432"
    }
  ]
}
```

### Key Privacy & 3-Way On-Chain Authenticity Properties

1. **Zero On-Chain PII**: Neither the on-chain token nor the issuer document contains any user name, account ID, email, phone number, or social graph link.
2. **3-Way Gifted-Token Spoofing Defense (`verifyPomiIssuedPassport`)**: Because anyone can mint an ERC-721/ERC-8004 token pointing to an arbitrary `tokenURI` and `transferFrom` it to Pomi's issuer wallet, verifiers MUST execute all three on-chain ABI checks against `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` on Base Mainnet (`eip155:8453`):

| Check | On-Chain ABI Call & Selector | Required Verification Condition |
| :--- | :--- | :--- |
| **1. Issuer Wallet Ownership** | `ownerOf(uint256)` (`0x6352211e`) | `ownerOf(tokenId)` MUST equal `ownerOf(1243757)` (`0xb17f5fd63e4fa07d996133832f3c08e9371579e9`, the wallet holding Pomi's live issuer registration under `registrations`). |
| **2. Canonical Issuer Document URI** | `tokenURI(uint256)` (`0xc87b56dd`) | `tokenURI(tokenId)` MUST equal `https://pomi.to/.well-known/acorn-passport.json`. |
| **3. Un-Transferred `agentWallet` Metadata** | `getMetadata(uint256,string)` (`0xcb4799f2`) with key `"agentWallet"` | `getMetadata(tokenId, "agentWallet")` returns ABI `bytes` (20 raw binary bytes) and MUST decode to the exact same Pomi issuer wallet address (`0xb17f5fd63e4fa07d996133832f3c08e9371579e9`). Because ERC-8004 clears `agentWallet` upon transfer (`transferFrom`), third-party gifted tokens fail closed (`agent_wallet_mismatch`). |

> **Base Mainnet Convenience Getter Note**: Pomi's canonical 3-way check calls `getMetadata(uint256,string)` (`0xcb4799f2`) with key `"agentWallet"`. Base Mainnet's deployed ERC-8004 contract (`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`) also exposes `getAgentWallet(uint256)` (`0x00339509`), which returns the ABI `address` directly and matches the exact same issuer wallet (`0xb17f5fd63e4fa07d996133832f3c08e9371579e9` for token `1243757`).

---

## 5. Reference On-Chain Resolver

Reference implementation: [`src/erc8004-rpc.ts`](../src/erc8004-rpc.ts) and [`src/erc8004-resolver.ts`](../src/erc8004-resolver.ts).

`resolveErc8004Registration` performs the on-chain half of Section 3 with read-only calls. It never signs or submits a transaction.

1. The CAIP-10 registry must be in the caller's allowlist, and `eth_chainId` must match it.
2. One `eth_blockNumber` result pins `ownerOf`, `tokenURI`, and `getMetadata(uint256, "agentWallet")` to the same block. The `getMetadata` call is the canonical third read. With `crossCheckAgentWallet: true`, `getAgentWallet(uint256)` is also read at that block and must agree.
3. The registration document is read from an `https:` or `data:` URI with limits on time, size, and redirects. Every hostname, resolved address, and redirect target must be public, and only port 443 is allowed. The default transport connects only to the addresses it validated, which prevents DNS rebinding.
4. The document must pass the bidirectional check. An empty or missing `registrations` array is rejected here, which is stricter than invariant 5 in Section 3.

| Status | Category | Re-approval |
| :--- | :--- | :--- |
| `valid` | none | No |
| `invalid_request` | `request` | No |
| `disallowed_registry`, `wrong_chain`, `ssrf_blocked`, `agent_wallet_unsupported` | `policy` | No |
| `rpc_error` | `rpc` | No |
| `token_not_found`, `inactive_document`, `empty_registrations`, `identity_mismatch` | `identity` | No |
| `document_fetch_error` | `document` | No |
| `owner_changed`, `uri_changed`, `document_changed` | `change` | Yes |

`verifyPomiIssuedPassportOnChain` applies the Section 4 rule to a token in the official Base Mainnet registry. It makes the same pinned reads and passes them to `verifyPomiIssuedPassport`. A failed check returns status `identity_mismatch`, with `code` naming the check (for example `owner_mismatch` or `agent_wallet_mismatch`). The issuer document is shared by every token, so this function does not fetch it.

Only `valid` returns `ok: true`. An `rpc_error` means the chain gave no usable answer. It says nothing about whether the identity is genuine, so callers should retry later and must not accept it.

For both entry points, transport failures take precedence over reverts and return `rpc_error`. A revert on any of the three canonical reads or a zero owner returns `token_not_found`. If all three succeed and the owner is nonzero, a revert on the opt-in `getAgentWallet` read returns `agent_wallet_unsupported`: the registry may not implement the getter. The result retains `owner`, `tokenUri`, `agentWalletMetadataHex`, and the decoded `agentWallet`, but verification fails closed. If the cross-check is not enabled, the getter is not called.

Change detection compares against a `previousSnapshot` stored when the owner last approved the agent. `document_changed` applies only when that snapshot includes `documentHash`. After a new approval, store a new snapshot.

A custom `Erc8004RpcClient` (for example, one backed by viem or ethers) must throw `Erc8004RpcError("contract_revert", ...)` for contract reverts. Any other error is reported as `rpc_error`.

Run the offline demo with `npm run example:onchain`.
