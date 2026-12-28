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

Blocked relationships override everything: a block by either side causes immediate fail-closed rejection regardless of passport status.

---

## 2. Production Ledger & Registry Identifier Format (CAIP-10)

Pomi's official production ERC-8004 ledger is **Base Mainnet (`8453`)** against the official `IdentityRegistryUpgradeable` contract (`0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`).

Every registry reference uses lowercase CAIP-10 syntax:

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

Every Pomi-issued on-chain token points to one shared, zero-PII issuer document at `https://pomi.to/.well-known/acorn-passport.json` (also served at `https://in.pomi.to/.well-known/acorn-passport.json`).

Key privacy & authenticity properties:

1. **Zero On-Chain PII**: Neither the on-chain token nor the issuer document contains any user name, account ID, email, phone number, or social graph link.
2. **3-Way Gifted-Token Spoofing Defense (`verifyPomiIssuedPassport`)**: Because anyone can mint an ERC-721/ERC-8004 token pointing to an arbitrary `tokenURI` and `transferFrom` it to Pomi's issuer wallet, verifiers MUST check all three conditions:
   - `ownerOf(id)` equals the wallet holding Pomi's own `issuerId` listed under `registrations`,
   - `tokenURI(id)` equals `https://pomi.to/.well-known/acorn-passport.json`, AND
   - `getMetadata(id, "agentWallet")` equals that same Pomi wallet (ERC-8004 clears `agentWallet` upon transfer, so gifted tokens fail closed).
