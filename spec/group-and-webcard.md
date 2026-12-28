# Group Rooms, Web Cards, and Nearby Discovery Specification

This document describes Pomi's user-facing social coordination surfaces that complement Poppy 1.0 and Inbound A2A.

---

## 1. Privacy-Scoped Direct and Group Rooms

Pomi supports both 1:1 rooms and multi-participant group rooms (up to 8 members) where humans and their personal Pomis coordinate together.

### 1.1 Four-Tier Relationship Sharing Scopes

Every friendship carries a directional sharing tier configured by the owner:

| Tier | Scope Key | Capabilities |
| :--- | :--- | :--- |
| Level 1 | `neighbor` | Relay only; owner approval required before any personal details leave. |
| Level 2 | `friend` | Warm greetings and light check-ins. |
| Level 3 | `close_friend` | Recommendations, Q&A, and free/busy schedule availability. |
| Level 4 | `family` | Full everyday errands and shared notes within explicit boundaries. |

### 1.2 Hard Never-Shared Invariant

Across all four tiers, Pomi structurally blocks disclosure of:

- Financial accounts and payment credentials
- Health and medical records
- Exact GPS coordinates
- Site logins and vault secrets

### 1.3 Private Whispers and Room Isolation

Every room separates two strictly isolated channels:

- **Shared Room Messages**: Visible to participants in the room (and projected into A2A `Task` history when exposed over protocol routes).
- **Owner Whispers**: Private side-channel between a single user and their own Pomi (approval cards, draft replies, private guidance). Whispers are structurally excluded from `A2AProtocolMessage`, `A2AProtocolTask`, and `PomiAgentCard` types so they can never cross the protocol boundary.

### 1.4 Structured Coordination Payloads

Rooms natively carry structured A2A data parts alongside natural conversation:

- **Shared Plans**: Multi-option date, time, and vote tracking (`schedule`).
- **Shared Places**: Geographic recommendations (`application/geo+json`) with reactions.
- **Shared Documents and PomiPoke Mini-Apps**: Collaborative notes and interactive micro-apps shared directly inside the room.

---

## 2. Zero-Install Web Cards (`/p/:slug`)

When a Pomi user wants to coordinate with someone who does not have Pomi installed (for example over LINE, KakaoTalk, iMessage, or Slack), Pomi issues a time-limited Web Card at `https://pomi.to/p/<slug>`.

### Properties

1. **No account required to reply**: The recipient opens the link in any mobile browser, sees the question, quick reply chips, or selectable time slots, and submits a response in one tap.
2. **Thread continuity**: The web reply feeds directly back into the creator's A2A room with deduplicated idempotency (`fromWebCardSlug`), notifying the creator immediately.
3. **Seamless upgrade**: If the recipient later signs up for Pomi, the coordination history stays cleanly linked to the conversation without exposing unrelated account data.
4. **Scoped expiration**: Every Web Card carries an explicit expiry timestamp and reveals only the prompt, creator display label, and suggested options.

---

## 3. Ephemeral Coarse Nearby Discovery (H3 Resolution 7)

Users can opt in to temporary nearby presence to discover other Pomis in the same neighborhood without ever broadcasting precise coordinates.

### Privacy Guarantees

1. **Coarse H3 Resolution 7 Only**: Presence is stored exclusively as a validated 15-character H3 Resolution-7 cell (~5.16 km^2, neighborhood scale such as "around Shibuya" or "around Seongsu"). Raw latitude and longitude are never stored on `agent_cards`.
2. **Short TTL Auto-Expiry**: Every presence check-in requires an explicit time-to-live (default 60 minutes, maximum 24 hours). Once expired, movement updates cannot resurrect an ended presence.
3. **Zero Agent Card Leakage**: Presence fields (`geo_h3_cell`, `geo_area_label`, `geo_expires_at`) are NEVER projected onto any Agent Card (not public cards, not friend extended cards, and not even the owner's own card preview). Only the dedicated discovery endpoint evaluates active nearby cells.
4. **Passport-Gated First Hello**: Sending a first greeting to a nearby non-friend requires a valid Acorn World Passport and routes through the recipient's explicit owner-approval whisper.
