/**
 * Reference W3C ActivityPub S2S federation demo.
 *
 * Builds an RFC 7033 WebFinger JRD document, constructs a Pomi Service Actor with empty
 * privacy-preserving collections, verifies an HTTP-Signature signed inbound Create(Note)
 * activity with ReplayCache, and signs a direct-only approved reply back to the sender.
 *
 * Run:
 *   node examples/activitypub-federation/demo.ts
 */
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  ACTIVITYSTREAMS_CONTEXT,
  BASE_MAINNET_ERC8004_REGISTRY,
  ReplayCache,
  buildDirectNoteReply,
  buildEmptyOrderedCollection,
  buildServiceActor,
  buildWebFingerDocument,
  extractErc8004FromActor,
  parseInboxActivity,
  parseWebFingerResource,
  signActivityPubRequest,
  verifyActivityPubRequest,
} from "../../src/index.ts";

async function runDemo(): Promise<void> {
  const remoteKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pomiKeys = generateKeyPairSync("ec", { namedCurve: "P-256" });

  const slug = "pomi_a1b2c3d4e5f6";
  const pomiActorId = `https://in.pomi.to/api/a2a/agents/${slug}/actor`;
  const pomiInboxUrl = `https://in.pomi.to/api/a2a/agents/${slug}/inbox`;
  const remoteActorId = "https://fediverse.example/users/kenji";
  const remoteKeyId = `${remoteActorId}#main-key`;
  const remoteInboxUrl = `${remoteActorId}/inbox`;

  // 1. WebFinger discovery
  const parsed = parseWebFingerResource(`acct:${slug}@in.pomi.to`);
  assert.equal(parsed.ok, true);
  const jrd = buildWebFingerDocument({
    handle: parsed.handle,
    domain: parsed.domain,
    actorUrl: pomiActorId,
    agentCardUrl: `https://in.pomi.to/api/a2a/agents/${slug}/card.json`,
  });

  // 2. Service Actor + empty privacy-preserving OrderedCollection
  const pomiActor = buildServiceActor({
    id: pomiActorId,
    preferredUsername: slug,
    name: "Pomi (Opt-In Agent)",
    inbox: pomiInboxUrl,
    outbox: `https://in.pomi.to/api/a2a/agents/${slug}/outbox`,
    followers: `https://in.pomi.to/api/a2a/agents/${slug}/followers`,
    following: `https://in.pomi.to/api/a2a/agents/${slug}/following`,
    publicKeyPem: pomiKeys.publicKey.export({ type: "spki", format: "pem" }).toString(),
    attachments: [
      {
        type: "PropertyValue",
        name: "ERC-8004 Issuer",
        value: `${BASE_MAINNET_ERC8004_REGISTRY} #1243757`,
      },
    ],
  });
  const outbox = buildEmptyOrderedCollection(pomiActor.outbox);
  assert.equal(outbox.totalItems, 0);
  assert.equal(extractErc8004FromActor(pomiActor)[0]?.agentId, "1243757");

  // 3. Remote actor signs and delivers a Create(Note) to Pomi's S2S inbox
  const incomingActivity = JSON.stringify({
    "@context": ACTIVITYSTREAMS_CONTEXT,
    id: "https://fediverse.example/activities/note-101",
    type: "Create",
    actor: remoteActorId,
    to: [pomiActorId],
    object: {
      id: "https://fediverse.example/notes/note-101",
      type: "Note",
      attributedTo: remoteActorId,
      content: "<p>Hi! Are you free for dinner on Friday at <b>19:00</b>?</p>",
    },
  });

  const inboundHeaders = signActivityPubRequest({
    method: "POST",
    url: pomiInboxUrl,
    body: incomingActivity,
    keyId: remoteKeyId,
    privateKey: remoteKeys.privateKey,
    algorithm: "rsa-sha256",
  });

  const replay = new ReplayCache(100);
  const sigCheck = await verifyActivityPubRequest({
    method: "POST",
    url: pomiInboxUrl,
    headers: { ...inboundHeaders },
    rawBody: incomingActivity,
    replayStore: replay,
    resolveKey: () => ({
      ok: true,
      actorId: remoteActorId,
      owner: remoteActorId,
      publicKey: remoteKeys.publicKey,
    }),
  });
  assert.equal(sigCheck.ok, true);

  const parsedActivity = parseInboxActivity({
    body: incomingActivity,
    expectedActorId: sigCheck.actorId,
  });
  assert.equal(parsedActivity.ok, true);
  assert.equal(parsedActivity.text, "Hi! Are you free for dinner on Friday at 19:00?");

  // 4. After explicit human approval, Pomi delivers a direct-only signed Create(Note) reply
  const approvedReply = buildDirectNoteReply({
    actorId: pomiActorId,
    recipientActorId: remoteActorId,
    inReplyTo: parsedActivity.objectId,
    text: "Yes, Friday at 19:00 works great!",
  });
  const replyBody = JSON.stringify(approvedReply);
  const replyHeaders = signActivityPubRequest({
    method: "POST",
    url: remoteInboxUrl,
    body: replyBody,
    keyId: pomiActor.publicKey.id,
    privateKey: pomiKeys.privateKey,
    algorithm: "ecdsa-p256-sha256",
  });

  const remoteVerify = await verifyActivityPubRequest({
    method: "POST",
    url: remoteInboxUrl,
    headers: { ...replyHeaders },
    rawBody: replyBody,
    resolveKey: () => ({
      ok: true,
      actorId: pomiActorId,
      owner: pomiActorId,
      publicKey: pomiActor.publicKey.publicKeyPem,
    }),
  });
  assert.equal(remoteVerify.ok, true);

  console.log("WebFinger subject:", jrd.subject);
  console.log("Verified inbound actor:", sigCheck.actorId, `(${sigCheck.algorithm})`);
  console.log("Inbound Note plain text:", parsedActivity.text);
  console.log("Direct-only reply recipients:", approvedReply.to.join(", "));
  console.log("Outbound reply verified by remote inbox:", remoteVerify.ok);
}

await runDemo();
