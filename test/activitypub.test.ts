import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import {
  A2A_AGENT_CARD_REL,
  ACTIVITYSTREAMS_CONTEXT,
  ACTIVITYSTREAMS_PUBLIC,
  BASE_MAINNET_ERC8004_REGISTRY,
  MAX_HTTP_SIGNATURE_SKEW_SEC,
  MAX_INBOX_BODY_BYTES,
  MAX_NOTE_TEXT_CHARS,
  ReplayCache,
  W3ID_SECURITY_CONTEXT,
  WEBFINGER_PROFILE_PAGE_REL,
  buildDirectNoteReply,
  buildEmptyOrderedCollection,
  buildServiceActor,
  buildWebFingerDocument,
  computeHttpDigest,
  extractErc8004FromActor,
  htmlToPlainText,
  parseHttpSignatureHeader,
  parseInboxActivity,
  parseWebFingerResource,
  signActivityPubRequest,
  verifyActivityPubRequest,
  verifyHttpDigest,
} from "../src/index.ts";

const INBOX_URL = "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/inbox";
const REMOTE_ACTOR_ID = "https://social.example/users/alice";
const REMOTE_KEY_ID = `${REMOTE_ACTOR_ID}#main-key`;
const FIXED_NOW_MS = Date.parse("2027-01-01T12:00:00.000Z");

function makeSampleCreateNote(actor = REMOTE_ACTOR_ID, id = "https://social.example/activities/1"): string {
  return JSON.stringify({
    "@context": ACTIVITYSTREAMS_CONTEXT,
    id,
    type: "Create",
    actor,
    published: "2027-01-01T12:00:00Z",
    to: ["https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor"],
    object: {
      id: "https://social.example/notes/1",
      type: "Note",
      attributedTo: actor,
      content: "<p>Hello &amp; welcome!<br/>See you at <b>19:00</b> &mdash; &#x1F330;</p>",
      published: "2027-01-01T12:00:00Z",
    },
  });
}

test("RFC 7033 WebFinger parser and builder produce canonical platform and per-user JRD links", () => {
  const platform = parseWebFingerResource("acct:pomi@IN.POMI.TO");
  assert.equal(platform.ok, true);
  assert.equal(platform.handle, "pomi");
  assert.equal(platform.domain, "in.pomi.to");
  assert.equal(platform.resource, "acct:pomi@in.pomi.to");

  const user = parseWebFingerResource("acct:pomi_a1b2c3d4e5f6@in.pomi.to");
  assert.equal(user.ok, true);
  assert.equal(user.handle, "pomi_a1b2c3d4e5f6");

  assert.equal(parseWebFingerResource("").ok, false);
  assert.equal(parseWebFingerResource("https://in.pomi.to/api/a2a/actor").code, "unsupported_scheme");
  assert.equal(parseWebFingerResource("acct:bad@user@in.pomi.to").code, "invalid_acct");
  assert.equal(parseWebFingerResource("acct:bad/handle@in.pomi.to").code, "invalid_acct");
  assert.equal(parseWebFingerResource("acct:pomi@localhost").code, "invalid_acct");

  const jrd = buildWebFingerDocument({
    handle: "pomi",
    domain: "in.pomi.to",
    actorUrl: "https://in.pomi.to/api/a2a/actor",
    agentCardUrl: "https://in.pomi.to/.well-known/agent-card.json",
    profilePageUrl: "https://pomi.to/a2a",
  });
  assert.equal(jrd.subject, "acct:pomi@in.pomi.to");
  assert.deepEqual(jrd.links, [
    { rel: "self", type: "application/activity+json", href: "https://in.pomi.to/api/a2a/actor" },
    { rel: A2A_AGENT_CARD_REL, type: "application/json", href: "https://in.pomi.to/.well-known/agent-card.json" },
    { rel: WEBFINGER_PROFILE_PAGE_REL, type: "text/html", href: "https://pomi.to/a2a" },
  ]);
});

test("ActivityPub Service Actor, empty OrderedCollection, and ERC-8004 extraction", () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = rsa.publicKey.export({ type: "spki", format: "pem" }).toString();
  const actor = buildServiceActor({
    id: "https://in.pomi.to/api/a2a/actor",
    preferredUsername: "pomi",
    name: "Pomi Personal AI Agent",
    inbox: "https://in.pomi.to/api/a2a/inbox",
    outbox: "https://in.pomi.to/api/a2a/outbox",
    followers: "https://in.pomi.to/api/a2a/followers",
    following: "https://in.pomi.to/api/a2a/following",
    publicKeyPem: pem,
    attachments: [
      {
        type: "PropertyValue",
        name: "ERC-8004 Passport",
        value: `eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432 #1243757`,
      },
      {
        type: "PropertyValue",
        name: "A2A Agent Card",
        value: "https://in.pomi.to/.well-known/agent-card.json",
      },
    ],
  });

  assert.deepEqual(actor["@context"], [ACTIVITYSTREAMS_CONTEXT, W3ID_SECURITY_CONTEXT]);
  assert.equal(actor.type, "Service");
  assert.equal(actor.manuallyApprovesFollowers, true);
  assert.equal(actor.publicKey.id, "https://in.pomi.to/api/a2a/actor#main-key");
  assert.equal(actor.publicKey.owner, actor.id);

  const outbox = buildEmptyOrderedCollection(actor.outbox);
  assert.equal(outbox.type, "OrderedCollection");
  assert.equal(outbox.totalItems, 0);
  assert.deepEqual(outbox.orderedItems, []);

  const extracted = extractErc8004FromActor(actor);
  assert.deepEqual(extracted, [
    { agentId: "1243757", agentRegistry: BASE_MAINNET_ERC8004_REGISTRY },
  ]);

  const fromStructured = extractErc8004FromActor({
    erc8004: {
      registrations: [
        { agentId: 42, agentRegistry: "eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432" },
      ],
    },
  });
  assert.deepEqual(fromStructured, [
    { agentId: "42", agentRegistry: BASE_MAINNET_ERC8004_REGISTRY },
  ]);
});

test("HTTP Signatures sign and verify across RSA-2048, RSA-3072, P-256 ECDSA, and Ed25519 (hs2019)", async () => {
  const rsa2048 = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsa3072 = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ed25519 = generateKeyPairSync("ed25519");

  const cases = [
    { label: "rsa-2048 rsa-sha256", pair: rsa2048, algorithm: "rsa-sha256" as const },
    { label: "rsa-3072 rsa-sha256", pair: rsa3072, algorithm: "rsa-sha256" as const },
    { label: "rsa-2048 hs2019", pair: rsa2048, algorithm: "hs2019" as const },
    { label: "p256 ecdsa-p256-sha256", pair: p256, algorithm: "ecdsa-p256-sha256" as const },
    { label: "p256 hs2019", pair: p256, algorithm: "hs2019" as const },
    { label: "ed25519 hs2019", pair: ed25519, algorithm: "hs2019" as const },
  ];

  for (const tc of cases) {
    const body = makeSampleCreateNote();
    const headers = signActivityPubRequest({
      method: "POST",
      url: INBOX_URL,
      body,
      keyId: REMOTE_KEY_ID,
      privateKey: tc.pair.privateKey,
      algorithm: tc.algorithm,
      date: new Date(FIXED_NOW_MS),
    });

    const verified = await verifyActivityPubRequest({
      method: "POST",
      url: INBOX_URL,
      headers: { ...headers },
      rawBody: body,
      nowMs: FIXED_NOW_MS,
      resolveKey: () => ({
        ok: true,
        actorId: REMOTE_ACTOR_ID,
        owner: REMOTE_ACTOR_ID,
        publicKey: tc.pair.publicKey,
      }),
    });
    assert.equal(verified.ok, true, `Expected ${tc.label} to verify, got ${verified.code}`);
    assert.equal(verified.actorId, REMOTE_ACTOR_ID);
    assert.equal(verified.algorithm, tc.algorithm);
  }
});

test("HTTP Signature verifier fails closed on tampered Digest, stale Date, missing headers, weak RSA, cross-host keyId, and oversized bodies", async () => {
  const rsa2048 = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsa1024 = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const body = makeSampleCreateNote();
  const baseHeaders = signActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    body,
    keyId: REMOTE_KEY_ID,
    privateKey: rsa2048.privateKey,
    algorithm: "rsa-sha256",
    date: new Date(FIXED_NOW_MS),
  });

  // 1. Tampered Digest (body modified after signing) and duplicate SHA-256 directives
  assert.equal(verifyHttpDigest(baseHeaders.digest, body), true);
  assert.equal(verifyHttpDigest(baseHeaders.digest, `${body} `), false);
  const tamperedDigest = computeHttpDigest(`${body} tampered`);
  assert.equal(verifyHttpDigest(`${baseHeaders.digest}, ${tamperedDigest}`, body), false);
  assert.equal(verifyHttpDigest(`${baseHeaders.digest}, ${baseHeaders.digest}`, body), false);
  assert.equal(verifyHttpDigest(`SHA-512=AAAA, ${baseHeaders.digest}`, body), true);
  const badDigest = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders },
    rawBody: body.replace("Hello", "Tampered"),
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.publicKey }),
  });
  assert.equal(badDigest.ok, false);
  assert.equal(badDigest.code, "digest_mismatch");

  const dupDigestReq = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders, digest: `${baseHeaders.digest}, ${tamperedDigest}` },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.publicKey }),
  });
  assert.equal(dupDigestReq.ok, false);
  assert.equal(dupDigestReq.code, "digest_mismatch");

  // 2. Stale Date (> 300s skew)
  const stale = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders },
    rawBody: body,
    nowMs: FIXED_NOW_MS + (MAX_HTTP_SIGNATURE_SKEW_SEC + 1) * 1_000,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.publicKey }),
  });
  assert.equal(stale.ok, false);
  assert.equal(stale.code, "stale_date");

  // 3. Missing required signed header (e.g. omitting `digest` from Signature headers list)
  const partialSigningString = `(request-target): post /api/a2a/agents/pomi_a1b2c3d4e5f6/inbox\nhost: in.pomi.to\ndate: ${baseHeaders.date}`;
  const partialSig = sign("sha256", Buffer.from(partialSigningString, "utf8"), rsa2048.privateKey).toString("base64");
  const missingReqHeader = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: {
      ...baseHeaders,
      signature: `keyId="${REMOTE_KEY_ID}",algorithm="rsa-sha256",headers="(request-target) host date",signature="${partialSig}"`,
    },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.publicKey }),
  });
  assert.equal(missingReqHeader.ok, false);
  assert.equal(missingReqHeader.code, "missing_required_header");

  // 4. Weak RSA (< 2048 bits) MUST be rejected even with a mathematically valid signature
  const fullSigningString = [
    "(request-target): post /api/a2a/agents/pomi_a1b2c3d4e5f6/inbox",
    "host: in.pomi.to",
    `date: ${baseHeaders.date}`,
    `digest: ${computeHttpDigest(body)}`,
  ].join("\n");
  const weakSig = sign("sha256", Buffer.from(fullSigningString, "utf8"), rsa1024.privateKey).toString("base64");
  const weakResult = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: {
      ...baseHeaders,
      signature: `keyId="${REMOTE_KEY_ID}",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="${weakSig}"`,
    },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa1024.publicKey }),
  });
  assert.equal(weakResult.ok, false);
  assert.equal(weakResult.code, "invalid_signature");

  // 5. Cross-host keyId MUST be rejected
  const crossHostHeaders = signActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    body,
    keyId: "https://evil.example/users/alice#main-key",
    privateKey: rsa2048.privateKey,
    date: new Date(FIXED_NOW_MS),
  });
  const crossHost = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...crossHostHeaders },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.publicKey }),
  });
  assert.equal(crossHost.ok, false);
  assert.equal(crossHost.code, "key_host_mismatch");

  // 6. publicKey.owner !== actor.id MUST be rejected
  const ownerMismatch = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({
      ok: true,
      actorId: REMOTE_ACTOR_ID,
      owner: "https://social.example/users/mallory",
      publicKey: rsa2048.publicKey,
    }),
  });
  assert.equal(ownerMismatch.ok, false);
  assert.equal(ownerMismatch.code, "owner_mismatch");

  // 7. Oversized body (> 32 KB) rejected fail-closed
  const hugeBody = "x".repeat(MAX_INBOX_BODY_BYTES + 1);
  const tooLarge = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders },
    rawBody: hugeBody,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.publicKey }),
  });
  assert.equal(tooLarge.ok, false);
  assert.equal(tooLarge.code, "payload_too_large");

  // 8. Algorithm-key mismatch and unsupported algorithm MUST fail closed
  const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const algMismatch = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: p256.publicKey }),
  });
  assert.equal(algMismatch.ok, false);
  assert.equal(algMismatch.code, "invalid_signature");

  // 9. Private key passed to verifier MUST be rejected (public keys only)
  const privRejected = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...baseHeaders },
    rawBody: body,
    nowMs: FIXED_NOW_MS,
    resolveKey: () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: rsa2048.privateKey }),
  });
  assert.equal(privRejected.ok, false);
  assert.equal(privRejected.code, "invalid_public_key");

  // 10. Malformed Signature header parser edge cases
  assert.equal(parseHttpSignatureHeader("").ok, false);
  assert.equal(parseHttpSignatureHeader('keyId="unterminated').ok, false);
  assert.equal(parseHttpSignatureHeader('keyId="a",keyId="b",headers="host",signature="AA=="').ok, false);
});

test("ReplayCache integration blocks immediate replay and fails closed under flooding", async () => {
  const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const replay = new ReplayCache(16);
  const resolveKey = () => ({ ok: true, actorId: REMOTE_ACTOR_ID, owner: REMOTE_ACTOR_ID, publicKey: p256.publicKey });

  const firstBody = makeSampleCreateNote(REMOTE_ACTOR_ID, "https://social.example/activities/first");
  const firstHeaders = signActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    body: firstBody,
    keyId: REMOTE_KEY_ID,
    privateKey: p256.privateKey,
    date: new Date(FIXED_NOW_MS),
  });

  const ok1 = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...firstHeaders },
    rawBody: firstBody,
    nowMs: FIXED_NOW_MS,
    replayStore: replay,
    resolveKey,
  });
  assert.equal(ok1.ok, true);

  // Direct replay rejected
  const dup = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...firstHeaders },
    rawBody: firstBody,
    nowMs: FIXED_NOW_MS,
    replayStore: replay,
    resolveKey,
  });
  assert.equal(dup.ok, false);
  assert.equal(dup.code, "replayed_request");

  // Fill remaining 15 slots in ReplayCache(16)
  for (let i = 1; i < 16; i++) {
    const body = makeSampleCreateNote(REMOTE_ACTOR_ID, `https://social.example/activities/fill-${i}`);
    const headers = signActivityPubRequest({
      method: "POST",
      url: INBOX_URL,
      body,
      keyId: REMOTE_KEY_ID,
      privateKey: p256.privateKey,
      date: new Date(FIXED_NOW_MS),
    });
    const res = await verifyActivityPubRequest({
      method: "POST",
      url: INBOX_URL,
      headers: { ...headers },
      rawBody: body,
      nowMs: FIXED_NOW_MS,
      replayStore: replay,
      resolveKey,
    });
    assert.equal(res.ok, true);
  }
  assert.equal(replay.count(), 16);

  // 17th fresh request fails closed, and victim's 1st request is STILL blocked
  const overflowBody = makeSampleCreateNote(REMOTE_ACTOR_ID, "https://social.example/activities/overflow");
  const overflowHeaders = signActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    body: overflowBody,
    keyId: REMOTE_KEY_ID,
    privateKey: p256.privateKey,
    date: new Date(FIXED_NOW_MS),
  });
  const overflowRes = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...overflowHeaders },
    rawBody: overflowBody,
    nowMs: FIXED_NOW_MS,
    replayStore: replay,
    resolveKey,
  });
  assert.equal(overflowRes.ok, false);
  assert.equal(overflowRes.code, "replayed_request");

  const victimReplay = await verifyActivityPubRequest({
    method: "POST",
    url: INBOX_URL,
    headers: { ...firstHeaders },
    rawBody: firstBody,
    nowMs: FIXED_NOW_MS,
    replayStore: replay,
    resolveKey,
  });
  assert.equal(victimReplay.ok, false);
  assert.equal(victimReplay.code, "replayed_request");
});

test("htmlToPlainText strips HTML markup cleanly with zero censorship and parseInboxActivity handles Create/Delete/Undo/Follow and actor spoofing", () => {
  assert.equal(
    htmlToPlainText("<p>Hello &amp; welcome!<br/>See you at <b>19:00</b> &#39;sharp&#39; &quot;OK&quot; &#x1F330;</p>"),
    "Hello & welcome!\nSee you at 19:00 'sharp' \"OK\" 🌰",
  );

  // Create(Note)
  const create = parseInboxActivity({
    body: makeSampleCreateNote(),
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(create.ok, true);
  assert.equal(create.type, "Create");
  assert.equal(create.objectType, "Note");
  assert.equal(create.text?.includes("Hello & welcome!"), true);
  assert.equal(create.text?.includes("19:00"), true);

  // Actor spoofing MUST fail closed
  const spoofed = parseInboxActivity({
    body: makeSampleCreateNote("https://social.example/users/victim"),
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(spoofed.ok, false);
  assert.equal(spoofed.code, "actor_mismatch");

  // attributedTo spoofing MUST fail closed
  const spoofedAttr = parseInboxActivity({
    body: {
      id: "https://social.example/activities/2",
      type: "Create",
      actor: REMOTE_ACTOR_ID,
      object: {
        id: "https://social.example/notes/2",
        type: "Note",
        attributedTo: "https://social.example/users/victim",
        content: "<p>Spoofed author</p>",
      },
    },
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(spoofedAttr.ok, false);
  assert.equal(spoofedAttr.code, "actor_mismatch");

  // Text exceeding 4000 chars rejected
  const tooLong = parseInboxActivity({
    body: {
      id: "https://social.example/activities/long",
      type: "Create",
      actor: REMOTE_ACTOR_ID,
      object: {
        id: "https://social.example/notes/long",
        type: "Note",
        content: `<p>${"a".repeat(MAX_NOTE_TEXT_CHARS + 1)}</p>`,
      },
    },
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(tooLong.ok, false);
  assert.equal(tooLong.code, "text_too_long");

  // Delete, Undo, Follow
  const del = parseInboxActivity({
    body: {
      id: "https://social.example/activities/del-1",
      type: "Delete",
      actor: REMOTE_ACTOR_ID,
      object: "https://social.example/notes/1",
    },
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(del.ok, true);
  assert.equal(del.type, "Delete");
  assert.equal(del.objectId, "https://social.example/notes/1");

  const undo = parseInboxActivity({
    body: {
      id: "https://social.example/activities/undo-1",
      type: "Undo",
      actor: REMOTE_ACTOR_ID,
      object: {
        id: "https://social.example/activities/follow-1",
        type: "Follow",
        actor: REMOTE_ACTOR_ID,
        object: "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor",
      },
    },
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(undo.ok, true);
  assert.equal(undo.type, "Undo");
  assert.equal(undo.objectType, "Follow");

  const follow = parseInboxActivity({
    body: {
      id: "https://social.example/activities/follow-1",
      type: "Follow",
      actor: REMOTE_ACTOR_ID,
      object: "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor",
    },
    expectedActorId: REMOTE_ACTOR_ID,
  });
  assert.equal(follow.ok, true);
  assert.equal(follow.type, "Follow");
  assert.equal(follow.target, "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor");
});

test("buildDirectNoteReply enforces direct-only addressing and never includes as:Public", () => {
  const reply = buildDirectNoteReply({
    actorId: "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor",
    recipientActorId: REMOTE_ACTOR_ID,
    inReplyTo: "https://social.example/notes/1",
    text: "Yes, Friday at 19:00 works & sounds great!",
    published: new Date(FIXED_NOW_MS),
  });

  assert.equal(reply["@context"], ACTIVITYSTREAMS_CONTEXT);
  assert.equal(reply.type, "Create");
  assert.deepEqual(reply.to, [REMOTE_ACTOR_ID]);
  assert.deepEqual(reply.object.to, [REMOTE_ACTOR_ID]);
  assert.equal(reply.to.includes(ACTIVITYSTREAMS_PUBLIC), false);
  assert.equal(reply.object.to.includes(ACTIVITYSTREAMS_PUBLIC), false);
  assert.equal("cc" in reply, false);
  assert.equal("bto" in reply, false);
  assert.equal(reply.object.inReplyTo, "https://social.example/notes/1");
  assert.equal(reply.object.content, "<p>Yes, Friday at 19:00 works &amp; sounds great!</p>");

  assert.throws(() =>
    buildDirectNoteReply({
      actorId: "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor",
      recipientActorId: ACTIVITYSTREAMS_PUBLIC,
      text: "Must never broadcast publicly",
    }),
  );
  assert.throws(() =>
    buildDirectNoteReply({
      actorId: "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor",
      recipientActorId: "as:Public",
      text: "Must never broadcast publicly via shorthand",
    }),
  );
  assert.throws(() =>
    buildDirectNoteReply({
      actorId: "https://in.pomi.to/api/a2a/agents/pomi_a1b2c3d4e5f6/actor",
      recipientActorId: "Public",
      text: "Must never broadcast publicly via bare Public",
    }),
  );
});
