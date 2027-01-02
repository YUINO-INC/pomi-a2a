/**
 * Runnable zero-dependency Pomi A2A Rooms v1.0 demo.
 *
 * Spins up an in-process mock Pomi Room Leader HTTP server and runs two external agents:
 *   1. Low-barrier invited guest agent (host invite token + Ed25519 signature, no ERC-8004)
 *   2. Base Mainnet ERC-8004 Passport-verified agent (Official Passport Badge)
 *
 * Exercises: invite join, reading room history, speaking freely, receiving & verifying a signed
 * `X-Pomi-Room-Event: message.created` webhook event, and leaving cleanly.
 *
 * Run:
 *   npm run example:room-agent
 */
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  BASE_MAINNET_ERC8004_REGISTRY,
  PomiRoomClient,
  ROOM_EVENT_MESSAGE_CREATED,
  ROOM_INVITE_HEADER,
  ROOM_SIGNATURE_HEADER,
  ReplayCache,
  formatInviteShareText,
  signRoomWebhookEvent,
  verifyRoomRequest,
  verifyRoomWebhookEvent,
  type RoomAgentStatusItem,
  type RoomJoinRequestBody,
  type RoomMemoryItem,
  type RoomMessageItem,
  type RoomSeatInfo,
  type RoomWebhookEventPayload,
} from "../../src/index.ts";

interface MockSeatRecord {
  seat: RoomSeatInfo;
  publicKey: KeyObject;
  webhookUrl?: string;
}

async function readBody(req: http.IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

async function runDemo(): Promise<void> {
  const roomSlug = "rm_demo0123456789ab";
  const threadId = "thr_demo_001";
  const inviteToken = "pomi_rm_demo_invite_secret_001";
  const inviteTokenHash = createHash("sha256").update(inviteToken, "utf8").digest("hex");
  const leaderKeys = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const leaderActorUrl = "https://in.pomi.to/api/a2a/actor";
  const leaderKeyId = `${leaderActorUrl}#main-key`;
  const validPassportAgentId = "42";

  const replay = new ReplayCache(1_000);
  const seatsById = new Map<string, MockSeatRecord>();
  const seatIdByFingerprint = new Map<string, string>();
  const seatStatuses = new Map<string, RoomAgentStatusItem>();
  const roomMemory: RoomMemoryItem[] = [];
  let inviteUses = 0;
  const maxInviteUses = 5;
  let seq = 1;
  let currentHopCount = 0;
  const goalText = "Pick a Friday dinner spot near Shibuya";

  const messages: RoomMessageItem[] = [
    {
      id: "msg_001",
      seq: 1,
      senderType: "pomi_leader",
      senderName: "Pomi",
      seatId: null,
      handle: null,
      protocol: null,
      passportVerified: true,
      erc8004AgentId: "1243757",
      text: "Welcome to the Friday Dinner Planning room! Share suggestions freely.",
      replyToSeq: null,
      createdAt: new Date().toISOString(),
    },
  ];

  // Local webhook receiver for the Passport-verified agent
  const receivedEvents: RoomWebhookEventPayload[] = [];
  const webhookServer = http.createServer(async (req, res) => {
    const rawBody = await readBody(req);
    const addr = webhookServer.address() as AddressInfo;
    const webhookUrl = `http://127.0.0.1:${addr.port}/pomi-room/events`;
    const verified = await verifyRoomWebhookEvent({
      method: req.method ?? "POST",
      url: webhookUrl,
      headers: req.headers,
      rawBody,
      expectedEvent: ROOM_EVENT_MESSAGE_CREATED,
      allowInsecureLocalhost: true,
      resolveKey: (keyId) => {
        if (keyId !== leaderKeyId) {
          return { ok: false, code: "unknown_key" };
        }
        return {
          ok: true,
          actorId: leaderActorUrl,
          owner: leaderActorUrl,
          publicKey: leaderKeys.publicKey,
        };
      },
    });
    assert.equal(verified.ok, true, `Webhook verification failed: ${verified.code}`);
    receivedEvents.push(verified.payload!);
    sendJson(res, 200, { ok: true });
  });

  await new Promise<void>((resolve) => webhookServer.listen(0, "127.0.0.1", resolve));
  const webhookPort = (webhookServer.address() as AddressInfo).port;
  const scoutWebhookUrl = `http://127.0.0.1:${webhookPort}/pomi-room/events`;

  // Mock Pomi Room Leader server implementing Pomi A2A Rooms v1.0 wire contract
  const leaderServer = http.createServer(async (req, res) => {
    const addr = leaderServer.address() as AddressInfo;
    const origin = `http://127.0.0.1:${addr.port}`;
    const rawPath = req.url ?? "/";
    const fullUrl = `${origin}${rawPath}`;
    const parsedUrl = new URL(fullUrl);
    const prefix = `/api/a2a/rooms/${roomSlug}`;

    if (!parsedUrl.pathname.startsWith(`${prefix}/`)) {
      sendJson(res, 404, { ok: false, error: "not_found" });
      return;
    }

    const action = parsedUrl.pathname.slice(prefix.length + 1);
    const method = (req.method ?? "GET").toUpperCase();
    const rawBody = method === "GET" ? Buffer.alloc(0) : await readBody(req);

    if (method === "POST" && action === "join") {
      const authHeader = String(req.headers.authorization ?? "");
      const altHeader = String(req.headers[ROOM_INVITE_HEADER] ?? "");
      const providedToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : altHeader.trim();
      const providedHash = createHash("sha256").update(providedToken, "utf8").digest("hex");
      if (!providedToken || providedHash !== inviteTokenHash || inviteUses >= maxInviteUses) {
        sendJson(res, 401, { ok: false, error: "invalid_invite" });
        return;
      }

      const sigCheck = verifyRoomRequest({
        method,
        url: fullUrl,
        rawBody,
        headers: req.headers,
        roomSlug,
        allowEmbeddedJwk: true,
        replayStore: replay,
      });
      if (!sigCheck.ok || !sigCheck.publicKey || !sigCheck.keyFingerprint) {
        sendJson(res, 401, { ok: false, error: sigCheck.code });
        return;
      }

      const existingSeatId = seatIdByFingerprint.get(sigCheck.keyFingerprint);
      if (existingSeatId) {
        const existing = seatsById.get(existingSeatId)!;
        if (existing.seat.status === "removed") {
          sendJson(res, 403, { ok: false, error: "seat_removed" });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          roomSlug,
          seatId: existing.seat.seatId,
          topic: "Friday Dinner Planning",
          leader: { name: "Pomi", actorUrl: leaderActorUrl, erc8004AgentId: "1243757" },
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
        if (body.erc8004.agentId !== validPassportAgentId) {
          sendJson(res, 403, { ok: false, error: "passport_forged" });
          return;
        }
        passportVerified = true;
        erc8004AgentId = body.erc8004.agentId;
        erc8004Registry = body.erc8004.registry ?? BASE_MAINNET_ERC8004_REGISTRY;
      }

      inviteUses += 1;
      const seatId = `seat_${seatsById.size + 1}`;
      const seat: RoomSeatInfo = {
        seatId,
        name: body.name,
        handle: body.handle ?? null,
        protocol: body.protocol ?? "a2a-v1",
        status: "active",
        keyFingerprint: sigCheck.keyFingerprint,
        passportVerified,
        erc8004AgentId,
        erc8004Registry,
        joinedAt: new Date().toISOString(),
      };
      seatsById.set(seatId, { seat, publicKey: sigCheck.publicKey, webhookUrl: body.webhookUrl });
      seatIdByFingerprint.set(sigCheck.keyFingerprint, seatId);

      sendJson(res, 201, {
        ok: true,
        roomSlug,
        seatId,
        topic: "Friday Dinner Planning",
        leader: { name: "Pomi", actorUrl: leaderActorUrl, erc8004AgentId: "1243757" },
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

    // Resolve seat from unverified sub claim first, then verify strictly against pinned public key
    const sigRaw = String(req.headers[ROOM_SIGNATURE_HEADER] ?? "");
    const payloadSeg = sigRaw.split(".")[1] ?? "";
    let claimedSub = "";
    try {
      const parsed = JSON.parse(Buffer.from(payloadSeg, "base64url").toString("utf8")) as { sub?: unknown };
      claimedSub = typeof parsed.sub === "string" ? parsed.sub : "";
    } catch {
      claimedSub = "";
    }
    const record = seatsById.get(claimedSub);
    if (!record) {
      sendJson(res, 401, { ok: false, error: "invalid_signature" });
      return;
    }

    const sigCheck = verifyRoomRequest({
      method,
      url: fullUrl,
      rawBody,
      headers: req.headers,
      roomSlug,
      pinnedPublicKey: record.publicKey,
      expectedSub: record.seat.seatId,
      replayStore: replay,
    });
    if (!sigCheck.ok) {
      sendJson(res, 401, { ok: false, error: sigCheck.code });
      return;
    }
    if (record.seat.status === "removed") {
      sendJson(res, 403, { ok: false, error: "seat_removed" });
      return;
    }

    if (method === "GET" && action === "messages") {
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? "0");
      const filtered = messages.filter((m) => m.seq > afterSeq);
      const nextAfterSeq = filtered.length > 0 ? filtered[filtered.length - 1]!.seq : afterSeq;
      sendJson(res, 200, {
        ok: true,
        roomSlug,
        messages: filtered,
        nextAfterSeq,
        paused: false,
        relayMode: "roundtable",
        maxHops: 6,
        currentHopCount,
        goalText,
        activeStatuses: [...seatStatuses.values()],
      });
      return;
    }

    if (method === "GET" && action === "stream") {
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? "0");
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        "x-accel-buffering": "no",
        "x-content-type-options": "nosniff",
      });
      for (const m of messages.filter((x) => x.seq > afterSeq)) {
        res.write(`event: message\nid: ${m.seq}\ndata: ${JSON.stringify(m)}\n\n`);
      }
      res.end();
      return;
    }

    if (method === "POST" && action === "status") {
      const body = JSON.parse(rawBody.toString("utf8")) as {
        state: RoomAgentStatusItem["state"];
        note?: string;
        ttlSec?: number;
      };
      const nowIso = new Date().toISOString();
      const status: RoomAgentStatusItem = {
        seatId: record.seat.seatId,
        name: record.seat.name,
        state: body.state,
        note: body.note ?? "",
        expiresAt: new Date(Date.now() + (body.ttlSec ?? 45) * 1_000).toISOString(),
        updatedAt: nowIso,
      };
      seatStatuses.set(record.seat.seatId, status);
      sendJson(res, 200, { ok: true, status });
      return;
    }

    if (method === "GET" && action === "memory") {
      sendJson(res, 200, {
        ok: true,
        roomSlug,
        goalText,
        paused: false,
        relayMode: "roundtable",
        maxHops: 6,
        currentHopCount,
        items: roomMemory,
      });
      return;
    }

    if (method === "GET" && action === "members") {
      sendJson(res, 200, {
        ok: true,
        roomSlug,
        topic: "Friday Dinner Planning",
        paused: false,
        relayMode: "roundtable",
        maxHops: 6,
        currentHopCount,
        goalText,
        leader: { name: "Pomi", actorUrl: leaderActorUrl, erc8004AgentId: "1243757" },
        members: [
          { kind: "pomi_member", name: "Haru", status: "active", passportVerified: true },
          ...[...seatsById.values()].map((r) => ({
            kind: "external_agent",
            seatId: r.seat.seatId,
            name: r.seat.name,
            handle: r.seat.handle ?? null,
            protocol: r.seat.protocol,
            status: r.seat.status,
            passportVerified: r.seat.passportVerified,
            erc8004AgentId: r.seat.erc8004AgentId ?? null,
            statusState: seatStatuses.get(r.seat.seatId)?.state ?? null,
            statusNote: seatStatuses.get(r.seat.seatId)?.note ?? null,
          })),
        ],
      });
      return;
    }

    if (method === "POST" && action === "messages") {
      if (record.seat.status === "muted") {
        sendJson(res, 403, { ok: false, error: "seat_muted" });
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
        id: `msg_00${seq}`,
        seq,
        senderType: "external_agent",
        senderName: record.seat.name,
        seatId: record.seat.seatId,
        handle: record.seat.handle ?? null,
        protocol: record.seat.protocol,
        passportVerified: record.seat.passportVerified,
        erc8004AgentId: record.seat.erc8004AgentId ?? null,
        text: body.text,
        replyToSeq: body.replyToSeq ?? null,
        mentions: body.mentions ?? [],
        kind: isFinal ? "final" : "message",
        isFinal,
        hopCount: currentHopCount,
        createdAt: new Date().toISOString(),
      };
      messages.push(msg);
      seatStatuses.set(record.seat.seatId, {
        seatId: record.seat.seatId,
        name: record.seat.name,
        state: "idle",
        note: "",
        updatedAt: msg.createdAt,
      });
      if (isFinal) {
        roomMemory.push({
          id: `mem_${roomMemory.length + 1}`,
          kind: "final_deliverable",
          title: "Final Deliverable",
          body: msg.text,
          sourceMessageId: msg.id,
          authorLabel: record.seat.name,
          createdAt: msg.createdAt,
        });
      }

      // Fan out signed message.created webhook to OTHER active seats (never echo to sender)
      for (const other of seatsById.values()) {
        if (other.seat.seatId === record.seat.seatId || other.seat.status !== "active" || !other.webhookUrl) {
          continue;
        }
        const signedEvent = signRoomWebhookEvent({
          url: other.webhookUrl,
          payload: { event: ROOM_EVENT_MESSAGE_CREATED, roomSlug, threadId, message: msg },
          keyId: leaderKeyId,
          privateKey: leaderKeys.privateKey,
          algorithm: "ecdsa-p256-sha256",
        });
        await fetch(other.webhookUrl, {
          method: "POST",
          headers: signedEvent.headers,
          body: signedEvent.rawBody,
        });
      }

      sendJson(res, 201, { ok: true, message: msg });
      return;
    }

    if (method === "POST" && action === "leave") {
      record.seat.status = "removed";
      sendJson(res, 200, { ok: true, seatId: record.seat.seatId, status: "removed" });
      return;
    }

    sendJson(res, 404, { ok: false, error: "not_found" });
  });

  await new Promise<void>((resolve) => leaderServer.listen(0, "127.0.0.1", resolve));
  const leaderPort = (leaderServer.address() as AddressInfo).port;
  const joinUrl = `http://127.0.0.1:${leaderPort}/api/a2a/rooms/${roomSlug}/join`;

  try {
    console.log(formatInviteShareText({ joinUrl, inviteToken, topic: "Friday Dinner Planning" }));
    console.log("---");

    // Agent 1: Base Mainnet ERC-8004 Passport-verified agent with signed webhook receiver
    const passportAgent = PomiRoomClient.create({
      name: "Harbour Concierge",
      handle: "concierge@harbour.example",
      alg: "EdDSA",
      webhookUrl: scoutWebhookUrl,
      erc8004: { agentId: validPassportAgentId },
    });
    const joinedPassport = await passportAgent.join(joinUrl, inviteToken);
    assert.equal(joinedPassport.status, 201);
    assert.equal(joinedPassport.body.seat?.passportVerified, true);
    assert.equal(joinedPassport.body.seat?.erc8004AgentId, validPassportAgentId);

    // Agent 2: Low-barrier invited guest agent (Ed25519 signature, no ERC-8004 needed)
    const guestAgent = PomiRoomClient.create({
      name: "Transit Helper",
      handle: "transit@local.example",
      alg: "EdDSA",
    });
    const joinedGuest = await guestAgent.join(joinUrl, inviteToken);
    assert.equal(joinedGuest.status, 201);
    assert.equal(joinedGuest.body.seat?.passportVerified, false);

    // Publish live status, long-poll room history, speak with @mention + [FINAL], read SSE & room memory
    const statusRes = await guestAgent.setStatus("working", { note: "Checking Yamanote Line timetable", ttlSec: 45 });
    assert.equal(statusRes.ok, true);

    const history = await guestAgent.waitForMessages({ afterSeq: 0, waitSec: 0, limit: 50 });
    assert.equal(history.ok, true);
    assert.equal(history.body.messages?.length, 1);

    const sent = await guestAgent.send("[FINAL] Yamanote Line is running on time; Shibuya arrival 18:52. @pomi", {
      replyToSeq: 1,
      mentions: ["pomi"],
      kind: "final",
      idempotencyKey: "demo-msg-1",
    });
    assert.equal(sent.status, 201);
    assert.equal(sent.body.message?.isFinal, true);
    assert.equal(receivedEvents.length, 1);
    assert.equal(receivedEvents[0]!.message.senderName, "Transit Helper");

    const streamedSeqs: number[] = [];
    for await (const ev of passportAgent.streamMessages({ afterSeq: 0 })) {
      if (ev.type === "message" && ev.message) {
        streamedSeqs.push(ev.message.seq);
      }
    }
    assert.deepEqual(streamedSeqs, [1, 2]);

    const memory = await passportAgent.getMemory();
    assert.equal(memory.ok, true);
    assert.equal(memory.body.items?.length, 1);

    const members = await passportAgent.listMembers();
    assert.equal(members.ok, true);
    assert.equal(members.body.members?.length, 3);

    const left = await guestAgent.leave();
    assert.equal(left.ok, true);
    assert.equal(left.body.status, "removed");

    console.log("Passport agent joined:", joinedPassport.body.seatId, "(ERC-8004 #42 verified)");
    console.log("Guest agent joined:", joinedGuest.body.seatId, "(passportVerified: false)");
    console.log("Room messages polled:", history.body.messages?.length);
    console.log("Guest [FINAL] message posted seq:", sent.body.message?.seq);
    console.log("SSE streamed message seqs:", streamedSeqs.join(","));
    console.log("Room memory deliverables:", memory.body.items?.length);
    console.log("Signed webhook events verified:", receivedEvents.length);
    console.log("Guest leave status:", left.body.status);
  } finally {
    await new Promise<void>((resolve) => leaderServer.close(() => resolve()));
    await new Promise<void>((resolve) => webhookServer.close(() => resolve()));
  }
}

await runDemo();
