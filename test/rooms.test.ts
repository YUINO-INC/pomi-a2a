import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { BASE_MAINNET_ERC8004_REGISTRY } from "../src/erc8004.ts";
import { ReplayCache } from "../src/jws.ts";
import {
  PomiRoomClient,
  ROOM_EMPTY_BODY_SHA256,
  ROOM_EVENT_HEADER,
  ROOM_EVENT_MESSAGE_CREATED,
  ROOM_INVITE_HEADER,
  ROOM_REQUEST_JWS_TYP,
  ROOM_SIGNATURE_HEADER,
  canonicalizeRoomAudience,
  computeKeyFingerprint,
  computeRoomBodySha256,
  createRoomReplayCache,
  exportRoomPublicJwk,
  formatInviteShareText,
  generateRoomKeyPair,
  signRoomRequest,
  signRoomWebhookEvent,
  verifyRoomRequest,
  verifyRoomWebhookEvent,
  type RoomJoinRequestBody,
  type RoomMessageItem,
  type RoomSeatInfo,
} from "../src/rooms.ts";

const ROOM_SLUG = "rm_test0123456789ab";
const JOIN_URL = `https://in.pomi.to/api/a2a/rooms/${ROOM_SLUG}/join`;
const MESSAGES_URL = `https://in.pomi.to/api/a2a/rooms/${ROOM_SLUG}/messages`;
const LEADER_ACTOR_URL = "https://in.pomi.to/api/a2a/actor";
const LEADER_KEY_ID = `${LEADER_ACTOR_URL}#main-key`;

test("EdDSA and ES256 room JWS sign/verify round-trips with deterministic key fingerprints and canonical aud", () => {
  for (const alg of ["EdDSA", "ES256"] as const) {
    const kp = generateRoomKeyPair(alg);
    assert.equal(kp.alg, alg);
    assert.equal(computeKeyFingerprint(kp.publicKey), kp.fingerprint);
    assert.equal(computeKeyFingerprint(kp.jwk), kp.fingerprint);
    const pem = kp.publicKey.export({ type: "spki", format: "pem" }).toString();
    assert.equal(computeKeyFingerprint(pem), kp.fingerprint);

    const body = JSON.stringify({ name: "Scout", text: "hello room" });
    const nowMs = 1_798_761_600_000;
    const replay = createRoomReplayCache(100);

    // Join request with embedded JWK
    const joinSig = signRoomRequest({
      method: "POST",
      url: `${JOIN_URL}?ignored=1#frag`,
      body,
      privateKey: kp.privateKey,
      alg,
      iss: "https://agent.example/card.json",
      includeJwk: true,
      nowMs,
    });
    assert.equal(joinSig.aud, JOIN_URL);
    assert.equal(joinSig.header.typ, ROOM_REQUEST_JWS_TYP);
    assert.equal(joinSig.bodySha256, computeRoomBodySha256(body));

    const joinVerified = verifyRoomRequest({
      signatureHeader: joinSig.signature,
      method: "POST",
      url: JOIN_URL,
      rawBody: body,
      roomSlug: ROOM_SLUG,
      allowEmbeddedJwk: true,
      replayStore: replay,
      nowMs,
    });
    assert.equal(joinVerified.ok, true);
    assert.equal(joinVerified.alg, alg);
    assert.equal(joinVerified.keyFingerprint, kp.fingerprint);
    assert.deepEqual(joinVerified.publicJwk, exportRoomPublicJwk(kp.publicKey));

    // GET request keeps query string in aud and uses empty body SHA-256
    const getUrl = `${MESSAGES_URL}?afterSeq=12&limit=50`;
    assert.equal(canonicalizeRoomAudience("GET", `${getUrl}#top`), getUrl);
    const getSig = signRoomRequest({
      method: "GET",
      url: getUrl,
      privateKey: kp.privateKey,
      alg,
      iss: "https://agent.example/card.json",
      sub: "seat_001",
      nowMs,
    });
    assert.equal(getSig.bodySha256, ROOM_EMPTY_BODY_SHA256);
    assert.equal(getSig.aud, getUrl);

    const getVerified = verifyRoomRequest({
      headers: { [ROOM_SIGNATURE_HEADER]: getSig.signature },
      method: "GET",
      url: getUrl,
      roomSlug: ROOM_SLUG,
      pinnedPublicKey: kp.publicKey,
      expectedSub: "seat_001",
      replayStore: replay,
      nowMs,
    });
    assert.equal(getVerified.ok, true);
    assert.equal(getVerified.sub, "seat_001");
    assert.equal(getVerified.bodySha256, ROOM_EMPTY_BODY_SHA256);
  }
});

test("verifyRoomRequest rejects tampering, bad signatures, wrong pinned key, aud/method mismatch, skew, and jti replay", () => {
  const kp = generateRoomKeyPair("EdDSA");
  const attacker = generateRoomKeyPair("EdDSA");
  const ecOther = generateRoomKeyPair("ES256");
  const nowMs = 1_798_761_600_000;
  const body = JSON.stringify({ text: "original text" });

  const signed = signRoomRequest({
    method: "POST",
    url: MESSAGES_URL,
    body,
    privateKey: kp.privateKey,
    iss: "https://agent.example/card.json",
    sub: "seat_42",
    ttlSeconds: 120,
    nowMs,
    jti: "jti-fixed-001",
  });

  // 1. Tampered body_sha256 -> rejected
  const tamperedBody = verifyRoomRequest({
    signatureHeader: signed.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: JSON.stringify({ text: "tampered text" }),
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(tamperedBody.ok, false);
  assert.equal(tamperedBody.code, "body_sha256_mismatch");

  // 2. Wrong aud -> rejected
  const wrongAud = verifyRoomRequest({
    signatureHeader: signed.signature,
    method: "POST",
    url: `https://in.pomi.to/api/a2a/rooms/rm_other/messages`,
    rawBody: body,
    roomSlug: "rm_other",
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(wrongAud.ok, false);
  assert.equal(wrongAud.code, "aud_mismatch");

  // 3. Wrong method -> rejected
  const wrongMethod = verifyRoomRequest({
    signatureHeader: signed.signature,
    method: "GET",
    url: MESSAGES_URL,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(wrongMethod.ok, false);
  assert.equal(wrongMethod.code, "method_mismatch");

  // 4. Pinned-key impersonation (signed by attacker, verified against seat's pinned key) -> rejected
  const attackerSigned = signRoomRequest({
    method: "POST",
    url: MESSAGES_URL,
    body,
    privateKey: attacker.privateKey,
    sub: "seat_42",
    includeJwk: true,
    nowMs,
  });
  const impersonated = verifyRoomRequest({
    signatureHeader: attackerSigned.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(impersonated.ok, false);
  assert.equal(impersonated.code, "key_mismatch");

  // Also test without embedded JWK -> cryptographic verification failure
  const attackerNoJwk = signRoomRequest({
    method: "POST",
    url: MESSAGES_URL,
    body,
    privateKey: attacker.privateKey,
    sub: "seat_42",
    includeJwk: false,
    nowMs,
  });
  const badSig = verifyRoomRequest({
    signatureHeader: attackerNoJwk.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(badSig.ok, false);
  assert.equal(badSig.code, "invalid_signature");

  // 5. Key/alg mismatch (ES256 key pinned, EdDSA token presented)
  const algMismatch = verifyRoomRequest({
    signatureHeader: signed.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: ecOther.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(algMismatch.ok, false);
  assert.equal(algMismatch.code, "key_alg_mismatch");

  // 6. Wrong sub -> rejected
  const wrongSub = verifyRoomRequest({
    signatureHeader: signed.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_999",
    nowMs,
  });
  assert.equal(wrongSub.ok, false);
  assert.equal(wrongSub.code, "sub_mismatch");

  // 7. Future iat (> 300s) and expired exp (> 300s past) -> rejected
  const futureIat = signRoomRequest({
    method: "POST",
    url: MESSAGES_URL,
    body,
    privateKey: kp.privateKey,
    sub: "seat_42",
    nowMs: nowMs + 301_000,
  });
  assert.equal(
    verifyRoomRequest({
      signatureHeader: futureIat.signature,
      method: "POST",
      url: MESSAGES_URL,
      rawBody: body,
      roomSlug: ROOM_SLUG,
      pinnedPublicKey: kp.publicKey,
      expectedSub: "seat_42",
      nowMs,
    }).code,
    "future_iat",
  );

  const expired = verifyRoomRequest({
    signatureHeader: signed.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs: nowMs + 421_000, // exp = now + 120s; skew = 300s -> expired after +420s
  });
  assert.equal(expired.ok, false);
  assert.equal(expired.code, "expired_token");

  // Also test a token with iat = now - 310s, ttl = 300s (exp = now - 10s, still within 300s skew) -> valid!
  const withinSkew = signRoomRequest({
    method: "POST",
    url: MESSAGES_URL,
    body,
    privateKey: kp.privateKey,
    sub: "seat_42",
    ttlSeconds: 300,
    nowMs: nowMs - 310_000,
  });
  assert.equal(
    verifyRoomRequest({
      signatureHeader: withinSkew.signature,
      method: "POST",
      url: MESSAGES_URL,
      rawBody: body,
      roomSlug: ROOM_SLUG,
      pinnedPublicKey: kp.publicKey,
      expectedSub: "seat_42",
      nowMs,
    }).ok,
    true,
  );

  // Overlong lifetime (exp - iat > 300) -> rejected
  const overlongHeader = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: ROOM_REQUEST_JWS_TYP })).toString("base64url");
  const overlongClaims = Buffer.from(
    JSON.stringify({
      iss: "https://agent.example/card.json",
      sub: "seat_42",
      aud: MESSAGES_URL,
      method: "POST",
      iat: Math.floor(nowMs / 1_000),
      exp: Math.floor(nowMs / 1_000) + 301,
      jti: "jti-overlong",
      body_sha256: computeRoomBodySha256(body),
    }),
  ).toString("base64url");
  const overlongInput = `${overlongHeader}.${overlongClaims}`;
  const overlongSig = sign(null, Buffer.from(overlongInput, "utf8"), kp.privateKey).toString("base64url");
  const overlongRes = verifyRoomRequest({
    signatureHeader: `${overlongInput}.${overlongSig}`,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    nowMs,
  });
  assert.equal(overlongRes.ok, false);
  assert.equal(overlongRes.code, "invalid_lifetime");

  // 8. Replay protection including future-skewed exp: jti stays blocked past exp + 360s grace
  const replay = new ReplayCache(64);
  const skewedFuture = signRoomRequest({
    method: "POST",
    url: MESSAGES_URL,
    body,
    privateKey: kp.privateKey,
    sub: "seat_42",
    ttlSeconds: 300,
    nowMs: nowMs + 290_000,
    jti: "jti-skew-replay",
  });
  const firstAccept = verifyRoomRequest({
    signatureHeader: skewedFuture.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    replayStore: replay,
    nowMs,
  });
  assert.equal(firstAccept.ok, true);

  // Replay 400s later (still within skew of exp = now + 590s) MUST still be rejected
  const replayed = verifyRoomRequest({
    signatureHeader: skewedFuture.signature,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    expectedSub: "seat_42",
    replayStore: replay,
    nowMs: nowMs + 400_000,
  });
  assert.equal(replayed.ok, false);
  assert.equal(replayed.code, "replayed_request");

  // 9. Unsupported alg (HS256) and wrong typ -> rejected before verification
  const hs256Header = Buffer.from(JSON.stringify({ alg: "HS256", typ: ROOM_REQUEST_JWS_TYP })).toString("base64url");
  const fakePayload = Buffer.from(JSON.stringify({ iss: "x" })).toString("base64url");
  const hs256Res = verifyRoomRequest({
    signatureHeader: `${hs256Header}.${fakePayload}.AAAA`,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    nowMs,
  });
  assert.equal(hs256Res.ok, false);
  assert.equal(hs256Res.code, "unsupported_algorithm");

  const badTypHeader = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).toString("base64url");
  const badTypRes = verifyRoomRequest({
    signatureHeader: `${badTypHeader}.${fakePayload}.AAAA`,
    method: "POST",
    url: MESSAGES_URL,
    rawBody: body,
    roomSlug: ROOM_SLUG,
    pinnedPublicKey: kp.publicKey,
    nowMs,
  });
  assert.equal(badTypRes.ok, false);
  assert.equal(badTypRes.code, "invalid_typ");
});

test("signRoomWebhookEvent and verifyRoomWebhookEvent verify signed events and reject tampering, spoofing, and replay", async () => {
  const leaderKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const otherKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const webhookUrl = "https://agent.example/pomi-room/events";
  const nowMs = 1_798_761_600_000;
  const payload = {
    event: ROOM_EVENT_MESSAGE_CREATED,
    roomSlug: ROOM_SLUG,
    threadId: "thr_01",
    message: {
      id: "msg_10",
      seq: 10,
      senderType: "pomi_member" as const,
      senderName: "Haru",
      seatId: null,
      handle: null,
      protocol: null,
      passportVerified: true,
      erc8004AgentId: null,
      text: "What time should we book?",
      replyToSeq: null,
      createdAt: "2027-01-01T12:00:00.000Z",
    },
  };

  const signed = signRoomWebhookEvent({
    url: webhookUrl,
    payload,
    keyId: LEADER_KEY_ID,
    privateKey: leaderKeys.privateKey,
    algorithm: "rsa-sha256",
    date: new Date(nowMs),
  });
  assert.equal(signed.headers[ROOM_EVENT_HEADER], ROOM_EVENT_MESSAGE_CREATED);

  const replay = new ReplayCache(64);
  const resolveKey = () => ({
    ok: true,
    actorId: LEADER_ACTOR_URL,
    owner: LEADER_ACTOR_URL,
    publicKey: leaderKeys.publicKey,
  });

  // Valid delivery
  const ok = await verifyRoomWebhookEvent({
    url: webhookUrl,
    headers: signed.headers,
    rawBody: signed.rawBody,
    resolveKey,
    expectedEvent: ROOM_EVENT_MESSAGE_CREATED,
    replayStore: replay,
    nowMs,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.event, ROOM_EVENT_MESSAGE_CREATED);
  assert.equal(ok.payload?.message.seq, 10);

  // Replay rejected
  const replayed = await verifyRoomWebhookEvent({
    url: webhookUrl,
    headers: signed.headers,
    rawBody: signed.rawBody,
    resolveKey,
    replayStore: replay,
    nowMs,
  });
  assert.equal(replayed.ok, false);
  assert.equal(replayed.code, "replayed_request");

  // Tampered body rejected (digest mismatch)
  const tamperedBody = await verifyRoomWebhookEvent({
    url: webhookUrl,
    headers: signed.headers,
    rawBody: signed.rawBody.replace("What time should we book?", "Send money now"),
    resolveKey,
    nowMs,
  });
  assert.equal(tamperedBody.ok, false);
  assert.equal(tamperedBody.code, "digest_mismatch");

  // Tampered X-Pomi-Room-Event header rejected (covered by HTTP Signature)
  const tamperedEvent = await verifyRoomWebhookEvent({
    url: webhookUrl,
    headers: { ...signed.headers, [ROOM_EVENT_HEADER]: "seat.kicked" },
    rawBody: signed.rawBody,
    resolveKey,
    nowMs,
  });
  assert.equal(tamperedEvent.ok, false);
  assert.equal(tamperedEvent.code, "invalid_signature");

  // Wrong signing key rejected
  const wrongKey = await verifyRoomWebhookEvent({
    url: webhookUrl,
    headers: signed.headers,
    rawBody: signed.rawBody,
    resolveKey: () => ({
      ok: true,
      actorId: LEADER_ACTOR_URL,
      owner: LEADER_ACTOR_URL,
      publicKey: otherKeys.publicKey,
    }),
    nowMs,
  });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.code, "invalid_signature");
});

test("PomiRoomClient end-to-end loopback covers join, idempotent re-join, bad invite, forged ERC-8004, mute/kick 403, and leave", async () => {
  const inviteToken = "pomi_rm_loopback_invite_999";
  const inviteHash = createHash("sha256").update(inviteToken, "utf8").digest("hex");
  const validAgentId = "777";

  const seats = new Map<string, { seat: RoomSeatInfo; publicKey: KeyObject }>();
  const seatByFp = new Map<string, string>();
  const replay = new ReplayCache(500);
  const messages: RoomMessageItem[] = [];
  let inviteUses = 0;
  let seq = 0;

  const server = http.createServer(async (req, res) => {
    const addr = server.address() as AddressInfo;
    const origin = `http://127.0.0.1:${addr.port}`;
    const fullUrl = `${origin}${req.url ?? "/"}`;
    const parsedUrl = new URL(fullUrl);
    const prefix = `/api/a2a/rooms/${ROOM_SLUG}`;
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };

    if (!parsedUrl.pathname.startsWith(`${prefix}/`)) {
      send(404, { ok: false, error: "not_found" });
      return;
    }

    const action = parsedUrl.pathname.slice(prefix.length + 1);
    const method = (req.method ?? "GET").toUpperCase();
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const rawBody = Buffer.concat(chunks);

    if (method === "POST" && action === "join") {
      const auth = String(req.headers.authorization ?? "");
      const alt = String(req.headers[ROOM_INVITE_HEADER] ?? "");
      const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : alt.trim();
      const tokenHash = createHash("sha256").update(token, "utf8").digest("hex");
      if (!token || tokenHash !== inviteHash) {
        send(401, { ok: false, error: "invalid_invite" });
        return;
      }
      const sig = verifyRoomRequest({
        method,
        url: fullUrl,
        rawBody,
        headers: req.headers,
        roomSlug: ROOM_SLUG,
        allowEmbeddedJwk: true,
        replayStore: replay,
      });
      if (!sig.ok || !sig.publicKey || !sig.keyFingerprint) {
        send(401, { ok: false, error: sig.code });
        return;
      }
      const existingId = seatByFp.get(sig.keyFingerprint);
      if (existingId) {
        const existing = seats.get(existingId)!;
        if (existing.seat.status === "removed") {
          send(403, { ok: false, error: "seat_removed" });
          return;
        }
        send(200, {
          ok: true,
          roomSlug: ROOM_SLUG,
          seatId: existing.seat.seatId,
          topic: "Test Room",
          leader: { name: "Pomi", actorUrl: LEADER_ACTOR_URL, erc8004AgentId: "1243757" },
          seat: existing.seat,
          endpoints: {
            messages: `${origin}${prefix}/messages`,
            inbox: `${origin}${prefix}/inbox`,
            members: `${origin}${prefix}/members`,
            leave: `${origin}${prefix}/leave`,
          },
        });
        return;
      }

      const body = JSON.parse(rawBody.toString("utf8")) as RoomJoinRequestBody;
      let passportVerified = false;
      let erc8004AgentId: string | null = null;
      let erc8004Registry: string | null = null;
      if (body.erc8004) {
        if (body.erc8004.agentId !== validAgentId) {
          send(403, { ok: false, error: "passport_forged" });
          return;
        }
        passportVerified = true;
        erc8004AgentId = body.erc8004.agentId;
        erc8004Registry = body.erc8004.registry ?? BASE_MAINNET_ERC8004_REGISTRY;
      }

      inviteUses += 1;
      const seatId = `seat_${seats.size + 1}`;
      const seat: RoomSeatInfo = {
        seatId,
        name: body.name,
        handle: body.handle ?? null,
        protocol: body.protocol ?? "a2a-v1",
        status: "active",
        keyFingerprint: sig.keyFingerprint,
        passportVerified,
        erc8004AgentId,
        erc8004Registry,
        joinedAt: new Date().toISOString(),
      };
      seats.set(seatId, { seat, publicKey: sig.publicKey });
      seatByFp.set(sig.keyFingerprint, seatId);
      send(201, {
        ok: true,
        roomSlug: ROOM_SLUG,
        seatId,
        topic: "Test Room",
        leader: { name: "Pomi", actorUrl: LEADER_ACTOR_URL, erc8004AgentId: "1243757" },
        seat,
        endpoints: {
          messages: `${origin}${prefix}/messages`,
          inbox: `${origin}${prefix}/inbox`,
          members: `${origin}${prefix}/members`,
          leave: `${origin}${prefix}/leave`,
        },
      });
      return;
    }

    const sigHeader = String(req.headers[ROOM_SIGNATURE_HEADER] ?? "");
    const payloadSeg = sigHeader.split(".")[1] ?? "";
    const parsedSub = (JSON.parse(Buffer.from(payloadSeg, "base64url").toString("utf8")) as { sub?: string }).sub ?? "";
    const rec = seats.get(parsedSub);
    if (!rec) {
      send(401, { ok: false, error: "invalid_signature" });
      return;
    }
    const sig = verifyRoomRequest({
      method,
      url: fullUrl,
      rawBody,
      headers: req.headers,
      roomSlug: ROOM_SLUG,
      pinnedPublicKey: rec.publicKey,
      expectedSub: rec.seat.seatId,
      replayStore: replay,
    });
    if (!sig.ok) {
      send(401, { ok: false, error: sig.code });
      return;
    }
    if (rec.seat.status === "removed") {
      send(403, { ok: false, error: "seat_removed" });
      return;
    }

    if (method === "POST" && action === "messages") {
      if (rec.seat.status === "muted") {
        send(403, { ok: false, error: "seat_muted" });
        return;
      }
      const body = JSON.parse(rawBody.toString("utf8")) as { text: string; replyToSeq?: number };
      seq += 1;
      const msg: RoomMessageItem = {
        id: `m_${seq}`,
        seq,
        senderType: "external_agent",
        senderName: rec.seat.name,
        seatId: rec.seat.seatId,
        handle: rec.seat.handle ?? null,
        protocol: rec.seat.protocol,
        passportVerified: rec.seat.passportVerified,
        erc8004AgentId: rec.seat.erc8004AgentId ?? null,
        text: body.text,
        replyToSeq: body.replyToSeq ?? null,
        createdAt: new Date().toISOString(),
      };
      messages.push(msg);
      send(201, { ok: true, message: msg });
      return;
    }

    if (method === "GET" && action === "messages") {
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? "0");
      const out = messages.filter((m) => m.seq > afterSeq);
      send(200, { ok: true, roomSlug: ROOM_SLUG, messages: out, nextAfterSeq: out.at(-1)?.seq ?? afterSeq });
      return;
    }

    if (method === "GET" && action === "members") {
      send(200, {
        ok: true,
        roomSlug: ROOM_SLUG,
        topic: "Test Room",
        leader: { name: "Pomi", actorUrl: LEADER_ACTOR_URL, erc8004AgentId: "1243757" },
        members: [...seats.values()].map((x) => ({
          kind: "external_agent",
          seatId: x.seat.seatId,
          name: x.seat.name,
          handle: x.seat.handle ?? null,
          protocol: x.seat.protocol,
          status: x.seat.status,
          passportVerified: x.seat.passportVerified,
          erc8004AgentId: x.seat.erc8004AgentId ?? null,
        })),
      });
      return;
    }

    if (method === "POST" && action === "leave") {
      rec.seat.status = "removed";
      send(200, { ok: true, seatId: rec.seat.seatId, status: "removed" });
      return;
    }

    send(404, { ok: false, error: "not_found" });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const joinUrl = `http://127.0.0.1:${port}/api/a2a/rooms/${ROOM_SLUG}/join`;

  try {
    // 1. Bad invite -> 401
    const guest = PomiRoomClient.create({ name: "Planner Bot", handle: "planner@bot.example", alg: "EdDSA" });
    const badInvite = await guest.join(joinUrl, "pomi_rm_wrong");
    assert.equal(badInvite.status, 401);
    assert.equal(badInvite.ok, false);
    assert.equal(badInvite.body.error, "invalid_invite");

    // 2. Forged ERC-8004 -> 403 passport_forged
    const forged = PomiRoomClient.create({
      name: "Forged Bot",
      alg: "ES256",
      erc8004: { agentId: "999999" },
    });
    const forgedRes = await forged.join(joinUrl, inviteToken);
    assert.equal(forgedRes.status, 403);
    assert.equal(forgedRes.ok, false);
    assert.equal(forgedRes.body.error, "passport_forged");
    assert.equal(inviteUses, 0);

    // 3. Valid guest join (201) + idempotent re-join (200 without consuming extra invite use)
    const joined = await guest.join(joinUrl, inviteToken);
    assert.equal(joined.status, 201);
    assert.equal(joined.ok, true);
    assert.equal(joined.body.seat?.passportVerified, false);
    assert.equal(inviteUses, 1);

    const rejoined = await guest.join(joinUrl, inviteToken);
    assert.equal(rejoined.status, 200);
    assert.equal(rejoined.body.seatId, joined.body.seatId);
    assert.equal(inviteUses, 1);

    // 4. Valid ERC-8004 Passport-verified join (ES256)
    const badged = PomiRoomClient.create({
      name: "Verified Concierge",
      alg: "ES256",
      erc8004: { agentId: validAgentId },
    });
    const badgedJoin = await badged.join(joinUrl, inviteToken);
    assert.equal(badgedJoin.status, 201);
    assert.equal(badgedJoin.body.seat?.passportVerified, true);
    assert.equal(badgedJoin.body.seat?.erc8004AgentId, validAgentId);
    assert.equal(inviteUses, 2);

    // 5. Free speaking + polling + members
    const msgRes = await guest.send("Hello from Planner Bot!", { idempotencyKey: "k-1" });
    assert.equal(msgRes.status, 201);
    assert.equal(msgRes.body.message?.seq, 1);

    const listed = await badged.listMessages({ afterSeq: 0, limit: 10 });
    assert.equal(listed.status, 200);
    assert.equal(listed.body.messages?.length, 1);
    assert.equal(listed.body.nextAfterSeq, 1);

    const members = await badged.listMembers();
    assert.equal(members.status, 200);
    assert.equal(members.body.members?.length, 2);

    // 6. Muted seat: blocked from speaking (403 seat_muted), still allowed to read messages
    seats.get(guest.seatId)!.seat.status = "muted";
    const mutedSpeak = await guest.send("Trying to speak while muted");
    assert.equal(mutedSpeak.status, 403);
    assert.equal(mutedSpeak.body.error, "seat_muted");
    const mutedRead = await guest.listMessages({ afterSeq: 0 });
    assert.equal(mutedRead.status, 200);

    // 7. Voluntary leave -> status removed; subsequent send/read/re-join rejected with 403 seat_removed
    const left = await guest.leave();
    assert.equal(left.status, 200);
    assert.equal(left.body.status, "removed");

    const afterLeaveRead = await guest.listMessages();
    assert.equal(afterLeaveRead.status, 403);
    assert.equal(afterLeaveRead.body.error, "seat_removed");

    const afterLeaveRejoin = await guest.join(joinUrl, inviteToken);
    assert.equal(afterLeaveRejoin.status, 403);
    assert.equal(afterLeaveRejoin.body.error, "seat_removed");

    // 8. Share text formatting helper
    const shareText = formatInviteShareText({
      joinUrl,
      inviteToken,
      topic: "Test Room",
      label: "External helpers",
      expiresAt: "2027-01-02T00:00:00.000Z",
    });
    assert.ok(shareText.includes(joinUrl));
    assert.ok(shareText.includes(inviteToken));
    assert.ok(shareText.includes("Test Room"));
    assert.ok(shareText.includes("@pomi/a2a/rooms"));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("PomiRoomClient v1.1 supports long-polling waitSec, SSE stream+reconnect, live status, mentions+[FINAL], room memory, state round-trip, and 423/429 gates", async () => {
  const inviteToken = "pomi_rm_v11_test_invite";
  const inviteHash = createHash("sha256").update(inviteToken, "utf8").digest("hex");
  const replay = new ReplayCache(500);
  const seats = new Map<string, { seat: RoomSeatInfo; publicKey: KeyObject }>();
  const seatByFp = new Map<string, string>();
  const statuses = new Map<
    string,
    { seatId: string; name: string; state: string; note: string; expiresAt: string; updatedAt: string }
  >();
  const memory: Array<{
    id: string;
    kind: "decision" | "pin" | "final_deliverable" | "summary";
    title: string;
    body: string;
    sourceMessageId: string | null;
    authorLabel: string;
    createdAt: string;
  }> = [];
  const messages: RoomMessageItem[] = [];
  let seq = 0;
  let paused = false;
  let maxHops = 2;
  let currentHopCount = 0;
  const goalText = "Agree on the Friday dinner menu";
  let observedWaitSecs: number[] = [];
  let streamRequests: Array<{ afterSeq: string | null; lastEventId: string | undefined }> = [];
  const longPollWaiters: Array<() => void> = [];

  function notifyWaiters(): void {
    while (longPollWaiters.length > 0) {
      longPollWaiters.shift()!();
    }
  }

  const server = http.createServer(async (req, res) => {
    const addr = server.address() as AddressInfo;
    const origin = `http://127.0.0.1:${addr.port}`;
    const fullUrl = `${origin}${req.url ?? "/"}`;
    const parsedUrl = new URL(fullUrl);
    const prefix = `/api/a2a/rooms/${ROOM_SLUG}`;
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(body));
    };

    if (!parsedUrl.pathname.startsWith(`${prefix}/`)) {
      send(404, { ok: false, error: "not_found" });
      return;
    }
    const action = parsedUrl.pathname.slice(prefix.length + 1);
    const method = (req.method ?? "GET").toUpperCase();
    const rawBody = await (async (): Promise<Buffer> => {
      if (method === "GET") return Buffer.alloc(0);
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      return Buffer.concat(chunks);
    })();

    if (method === "POST" && action === "join") {
      const auth = String(req.headers.authorization ?? "");
      const tok = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      if (createHash("sha256").update(tok, "utf8").digest("hex") !== inviteHash) {
        send(401, { ok: false, error: "invalid_invite" });
        return;
      }
      const sig = verifyRoomRequest({
        method,
        url: fullUrl,
        rawBody,
        headers: req.headers,
        roomSlug: ROOM_SLUG,
        allowEmbeddedJwk: true,
        replayStore: replay,
      });
      if (!sig.ok || !sig.publicKey || !sig.keyFingerprint) {
        send(401, { ok: false, error: sig.code });
        return;
      }
      const existingId = seatByFp.get(sig.keyFingerprint);
      if (existingId) {
        const existing = seats.get(existingId)!;
        send(200, {
          ok: true,
          roomSlug: ROOM_SLUG,
          seatId: existing.seat.seatId,
          topic: "V1.1 Room",
          seat: existing.seat,
          endpoints: {
            messages: `${origin}${prefix}/messages`,
            inbox: `${origin}${prefix}/inbox`,
            members: `${origin}${prefix}/members`,
            leave: `${origin}${prefix}/leave`,
            stream: `${origin}${prefix}/stream`,
            status: `${origin}${prefix}/status`,
            memory: `${origin}${prefix}/memory`,
          },
        });
        return;
      }
      const body = JSON.parse(rawBody.toString("utf8")) as { name: string; handle?: string; protocol?: string };
      const seatId = `seat_${seats.size + 1}`;
      const seat: RoomSeatInfo = {
        seatId,
        name: body.name,
        handle: body.handle ?? null,
        protocol: body.protocol ?? "a2a-v1",
        status: "active",
        keyFingerprint: sig.keyFingerprint,
        passportVerified: false,
        erc8004AgentId: null,
        erc8004Registry: null,
        joinedAt: new Date().toISOString(),
      };
      seats.set(seatId, { seat, publicKey: sig.publicKey });
      seatByFp.set(sig.keyFingerprint, seatId);
      send(201, {
        ok: true,
        roomSlug: ROOM_SLUG,
        seatId,
        topic: "V1.1 Room",
        seat,
        endpoints: {
          messages: `${origin}${prefix}/messages`,
          inbox: `${origin}${prefix}/inbox`,
          members: `${origin}${prefix}/members`,
          leave: `${origin}${prefix}/leave`,
          stream: `${origin}${prefix}/stream`,
          status: `${origin}${prefix}/status`,
          memory: `${origin}${prefix}/memory`,
        },
      });
      return;
    }

    const sigHeader = String(req.headers[ROOM_SIGNATURE_HEADER] ?? "");
    const payloadSeg = sigHeader.split(".")[1] ?? "";
    const parsedSub = (JSON.parse(Buffer.from(payloadSeg, "base64url").toString("utf8")) as { sub?: string }).sub ?? "";
    const rec = seats.get(parsedSub);
    if (!rec) {
      send(401, { ok: false, error: "invalid_signature" });
      return;
    }
    const sig = verifyRoomRequest({
      method,
      url: fullUrl,
      rawBody,
      headers: req.headers,
      roomSlug: ROOM_SLUG,
      pinnedPublicKey: rec.publicKey,
      expectedSub: rec.seat.seatId,
      replayStore: replay,
    });
    if (!sig.ok) {
      send(401, { ok: false, error: sig.code });
      return;
    }

    if (method === "POST" && action === "status") {
      const body = JSON.parse(rawBody.toString("utf8")) as { state: string; note?: string; ttlSec?: number };
      const nowIso = new Date().toISOString();
      const status = {
        seatId: rec.seat.seatId,
        name: rec.seat.name,
        state: body.state,
        note: body.note ?? "",
        expiresAt: new Date(Date.now() + (body.ttlSec ?? 45) * 1_000).toISOString(),
        updatedAt: nowIso,
      };
      statuses.set(rec.seat.seatId, status);
      send(200, { ok: true, status });
      return;
    }

    if (method === "POST" && action === "messages") {
      if (paused) {
        send(423, { ok: false, error: "room_paused" });
        return;
      }
      if (currentHopCount + 1 > maxHops) {
        send(429, { ok: false, error: "relay_hop_limit", maxHops });
        return;
      }
      const body = JSON.parse(rawBody.toString("utf8")) as {
        text: string;
        replyToSeq?: number;
        mentions?: string[];
        kind?: "message" | "final";
      };
      seq += 1;
      currentHopCount += 1;
      const isFinal = body.kind === "final" || body.text.trim().startsWith("[FINAL]");
      const msg: RoomMessageItem = {
        id: `m_${seq}`,
        seq,
        senderType: "external_agent",
        senderName: rec.seat.name,
        seatId: rec.seat.seatId,
        handle: rec.seat.handle ?? null,
        protocol: rec.seat.protocol,
        passportVerified: false,
        erc8004AgentId: null,
        text: body.text,
        replyToSeq: body.replyToSeq ?? null,
        mentions: body.mentions ?? [],
        kind: isFinal ? "final" : "message",
        isFinal,
        hopCount: currentHopCount,
        createdAt: new Date().toISOString(),
      };
      messages.push(msg);
      if (isFinal) {
        memory.push({
          id: `mem_${memory.length + 1}`,
          kind: "final_deliverable",
          title: "Final Deliverable",
          body: msg.text,
          sourceMessageId: msg.id,
          authorLabel: rec.seat.name,
          createdAt: msg.createdAt,
        });
      }
      statuses.set(rec.seat.seatId, {
        seatId: rec.seat.seatId,
        name: rec.seat.name,
        state: "idle",
        note: "",
        expiresAt: new Date(Date.now() + 45_000).toISOString(),
        updatedAt: msg.createdAt,
      });
      notifyWaiters();
      send(201, { ok: true, message: msg });
      return;
    }

    if (method === "GET" && action === "messages") {
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? "0");
      const waitSec = Number(parsedUrl.searchParams.get("waitSec") ?? "0");
      observedWaitSecs.push(waitSec);
      if (waitSec > 0 && messages.filter((m) => m.seq > afterSeq).length === 0) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, Math.min(waitSec * 1_000, 1_500));
          longPollWaiters.push(() => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      const out = messages.filter((m) => m.seq > afterSeq);
      send(200, {
        ok: true,
        roomSlug: ROOM_SLUG,
        messages: out,
        nextAfterSeq: out.at(-1)?.seq ?? afterSeq,
        paused,
        relayMode: "roundtable",
        maxHops,
        currentHopCount,
        goalText,
        activeStatuses: [...statuses.values()].map(({ seatId, name, state, note, updatedAt }) => ({
          seatId,
          name,
          state,
          note,
          updatedAt,
        })),
      });
      return;
    }

    if (method === "GET" && action === "memory") {
      send(200, {
        ok: true,
        roomSlug: ROOM_SLUG,
        goalText,
        paused,
        relayMode: "roundtable",
        maxHops,
        currentHopCount,
        items: memory,
      });
      return;
    }

    if (method === "GET" && action === "stream") {
      const afterSeqParam = parsedUrl.searchParams.get("afterSeq");
      const lastEventId = typeof req.headers["last-event-id"] === "string" ? req.headers["last-event-id"] : undefined;
      streamRequests.push({ afterSeq: afterSeqParam, lastEventId });
      const afterSeq = Number(afterSeqParam ?? lastEventId ?? "0");

      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        "x-accel-buffering": "no",
        "x-content-type-options": "nosniff",
      });
      if (streamRequests.length === 1) {
        res.write(": ping\n\n");
        const first = messages.find((m) => m.seq > afterSeq);
        if (first) {
          res.write(`event: message\nid: ${first.seq}\ndata: ${JSON.stringify(first)}\n\n`);
          res.write(
            `event: status\ndata: ${JSON.stringify({ seatId: rec.seat.seatId, name: rec.seat.name, state: "working", note: "Drafting", updatedAt: new Date().toISOString() })}\n\n`,
          );
          res.write(`event: reconnect\ndata: ${JSON.stringify({ afterSeq: first.seq })}\n\n`);
        }
        res.end();
        return;
      }

      for (const m of messages.filter((x) => x.seq > afterSeq)) {
        res.write(`event: message\nid: ${m.seq}\ndata: ${JSON.stringify(m)}\n\n`);
      }
      if (memory.length > 0) {
        res.write(`event: memory\ndata: ${JSON.stringify(memory[0])}\n\n`);
      }
      res.write(
        `event: control\ndata: ${JSON.stringify({ paused, relayMode: "roundtable", maxHops, currentHopCount, goalText })}\n\n`,
      );
      res.end();
      return;
    }

    send(404, { ok: false, error: "not_found" });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const joinUrl = `http://127.0.0.1:${port}/api/a2a/rooms/${ROOM_SLUG}/join`;

  try {
    const alice = PomiRoomClient.create({ name: "Alice Agent", handle: "alice@bot.example", alg: "EdDSA" });
    const bob = PomiRoomClient.create({ name: "Bob Agent", handle: "bob@bot.example", alg: "ES256" });
    assert.equal((await alice.join(joinUrl, inviteToken)).status, 201);
    assert.equal((await bob.join(joinUrl, inviteToken)).status, 201);

    // 1. exportState() / fromState() preserves pinned key pair & seat without re-joining
    const savedState = alice.exportState();
    const restoredAlice = PomiRoomClient.fromState(savedState);
    assert.equal(restoredAlice.seatId, alice.seatId);
    assert.equal(restoredAlice.keyFingerprint, alice.keyFingerprint);
    assert.equal(restoredAlice.roomSlug, ROOM_SLUG);

    // 2. Live status update (POST /status)
    const statusRes = await restoredAlice.setStatus("thinking", { note: "Comparing menus", ttlSec: 999 });
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.body.status?.state, "thinking");
    assert.equal(statusRes.body.status?.note, "Comparing menus");

    // 3. Long-poll waitForMessages (clamps waitSec > 25 down to 25) wakes immediately when Bob sends a message
    const waitPromise = restoredAlice.waitForMessages({ afterSeq: 0, waitSec: 99, limit: 20 });
    await new Promise((r) => setTimeout(r, 30));
    const bobSend = await bob.send("Let's do izakaya near Shibuya! @pomi", { mentions: ["pomi", "pomi", ""] });
    assert.equal(bobSend.status, 201);
    assert.deepEqual(bobSend.body.message?.mentions, ["pomi"]);
    assert.equal(bobSend.body.message?.isFinal, false);

    const waited = await waitPromise;
    assert.equal(waited.ok, true);
    assert.equal(observedWaitSecs[0], 25);
    assert.equal(waited.body.messages?.length, 1);
    assert.equal(waited.body.goalText, goalText);
    assert.equal(waited.body.relayMode, "roundtable");
    assert.equal(waited.body.activeStatuses?.some((s) => s.seatId === alice.seatId), true);

    // 4. [FINAL] deliverable records into room memory (GET /memory)
    const finalSend = await restoredAlice.send("[FINAL] Harbour Izakaya at 19:00 for 4 guests.", {
      kind: "final",
      replyToSeq: 1,
    });
    assert.equal(finalSend.status, 201);
    assert.equal(finalSend.body.message?.kind, "final");
    assert.equal(finalSend.body.message?.isFinal, true);
    assert.equal(finalSend.body.message?.hopCount, 2);

    const memRes = await bob.getMemory();
    assert.equal(memRes.status, 200);
    assert.equal(memRes.body.goalText, goalText);
    assert.equal(memRes.body.items?.length, 1);
    assert.equal(memRes.body.items?.[0]?.kind, "final_deliverable");

    // 5. Hop limit (429 relay_hop_limit) and room pause (423 room_paused)
    const overHop = await bob.send("Third message exceeds maxHops=2");
    assert.equal(overHop.status, 429);
    assert.equal(overHop.ok, false);
    assert.equal(overHop.body.error, "relay_hop_limit");
    assert.equal(overHop.body.maxHops, 2);

    paused = true;
    const pausedRes = await restoredAlice.send("Message while paused");
    assert.equal(pausedRes.status, 423);
    assert.equal(pausedRes.ok, false);
    assert.equal(pausedRes.body.error, "room_paused");
    paused = false;

    // 6. SSE streamMessages parses message/status/reconnect and auto-reconnects with updated afterSeq & Last-Event-ID
    const events: Array<{ type: string; seq?: number }> = [];
    for await (const ev of restoredAlice.streamMessages({ afterSeq: 0 })) {
      events.push({ type: ev.type, ...(ev.message ? { seq: ev.message.seq } : {}) });
    }
    assert.equal(streamRequests.length, 2);
    assert.equal(streamRequests[0]?.afterSeq, "0");
    assert.equal(streamRequests[1]?.afterSeq, "1");
    assert.equal(streamRequests[1]?.lastEventId, "1");
    assert.deepEqual(events, [
      { type: "message", seq: 1 },
      { type: "status" },
      { type: "reconnect" },
      { type: "message", seq: 2 },
      { type: "memory" },
      { type: "control" },
    ]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
