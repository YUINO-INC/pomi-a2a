import assert from "node:assert/strict";
import { createHash, type KeyObject } from "node:crypto";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { ReplayCache } from "../src/jws.ts";
import {
  MCP_ROOM_MESSAGES_RESOURCE_URI,
  MCP_SERVER_VERSION,
  createPomiRoomMcpServer,
  runStdioMcpServer,
  type McpJsonRpcNotification,
  type McpJsonRpcResponse,
} from "../src/mcp.ts";
import {
  ROOM_SIGNATURE_HEADER,
  verifyRoomRequest,
  type RoomMessageItem,
  type RoomSeatInfo,
} from "../src/rooms.ts";

async function readBody(req: http.IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of req) {
    chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  }
  return Buffer.concat(chunks);
}

interface MockRoomHarness {
  roomSlug: string;
  joinUrl: string;
  inviteToken: string;
  getInviteUses(): number;
  getActiveSseClients(): number;
  getStreamAttempts(): number;
  setFailSse(fail: boolean): void;
  pushExternalMessage(input: {
    senderName: string;
    senderType?: RoomMessageItem["senderType"];
    seatId?: string | null;
    text: string;
  }): RoomMessageItem;
  waitForSseSubscribers(minCount: number, timeoutMs?: number): Promise<void>;
  close(): Promise<void>;
}

async function startMockRoomServer(opts: { failSse?: boolean } = {}): Promise<MockRoomHarness> {
  const roomSlug = "rm_mcp0123456789ab";
  const inviteToken = "pomi_rm_mcp_secret_invite_token";
  const inviteHash = createHash("sha256").update(inviteToken, "utf8").digest("hex");
  const replay = new ReplayCache(1_000);
  const seats = new Map<string, { seat: RoomSeatInfo; publicKey: KeyObject }>();
  const seatByFp = new Map<string, string>();
  const sseClients = new Set<http.ServerResponse>();
  const longPollWaiters: Array<() => void> = [];
  const sseConnectWaiters: Array<() => void> = [];

  let failSse = opts.failSse === true;
  let streamAttempts = 0;
  let inviteUses = 0;
  let seq = 1;

  const messages: RoomMessageItem[] = [
    {
      id: "msg_1",
      seq: 1,
      senderType: "pomi_leader",
      senderName: "Pomi",
      seatId: null,
      handle: null,
      protocol: null,
      passportVerified: true,
      erc8004AgentId: "1243757",
      text: "Welcome to the MCP test room!",
      replyToSeq: null,
      createdAt: "2027-01-02T00:00:00.000Z",
    },
  ];

  function broadcastMessage(msg: RoomMessageItem): void {
    const frame = `event: message\nid: ${msg.seq}\ndata: ${JSON.stringify(msg)}\n\n`;
    for (const res of [...sseClients]) {
      try {
        res.write(frame);
      } catch {
        sseClients.delete(res);
      }
    }
    while (longPollWaiters.length > 0) {
      longPollWaiters.shift()!();
    }
  }

  function pushExternalMessage(input: {
    senderName: string;
    senderType?: RoomMessageItem["senderType"];
    seatId?: string | null;
    text: string;
  }): RoomMessageItem {
    seq += 1;
    const msg: RoomMessageItem = {
      id: `msg_${seq}`,
      seq,
      senderType: input.senderType ?? "pomi_member",
      senderName: input.senderName,
      seatId: input.seatId ?? null,
      handle: null,
      protocol: input.seatId ? "a2a-v1" : null,
      passportVerified: true,
      erc8004AgentId: null,
      text: input.text,
      replyToSeq: null,
      createdAt: new Date().toISOString(),
    };
    messages.push(msg);
    broadcastMessage(msg);
    return msg;
  }

  const server = http.createServer(async (req, res) => {
    const addr = server.address() as AddressInfo;
    const origin = `http://127.0.0.1:${addr.port}`;
    const fullUrl = `${origin}${req.url ?? "/"}`;
    const parsedUrl = new URL(fullUrl);
    const prefix = `/api/a2a/rooms/${roomSlug}`;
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
    const rawBody = method === "GET" ? Buffer.alloc(0) : await readBody(req);

    if (method === "POST" && action === "join") {
      const auth = String(req.headers.authorization ?? "");
      const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      if (createHash("sha256").update(token, "utf8").digest("hex") !== inviteHash) {
        send(401, { ok: false, error: "invalid_invite" });
        return;
      }
      const sig = verifyRoomRequest({
        method,
        url: fullUrl,
        rawBody,
        headers: req.headers,
        roomSlug,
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
          roomSlug,
          seatId: existing.seat.seatId,
          topic: "MCP Collab Room",
          seat: existing.seat,
          endpoints: {
            messages: `${origin}${prefix}/messages`,
            inbox: `${origin}${prefix}/inbox`,
            members: `${origin}${prefix}/members`,
            leave: `${origin}${prefix}/leave`,
            stream: `${origin}${prefix}/stream`,
          },
        });
        return;
      }
      inviteUses += 1;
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
        roomSlug,
        seatId,
        topic: "MCP Collab Room",
        seat,
        endpoints: {
          messages: `${origin}${prefix}/messages`,
          inbox: `${origin}${prefix}/inbox`,
          members: `${origin}${prefix}/members`,
          leave: `${origin}${prefix}/leave`,
          stream: `${origin}${prefix}/stream`,
        },
      });
      return;
    }

    const sigHeader = String(req.headers[ROOM_SIGNATURE_HEADER] ?? "");
    const payloadSeg = sigHeader.split(".")[1] ?? "";
    let parsedSub = "";
    try {
      parsedSub = (JSON.parse(Buffer.from(payloadSeg, "base64url").toString("utf8")) as { sub?: string }).sub ?? "";
    } catch {
      parsedSub = "";
    }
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
      roomSlug,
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

    if (method === "GET" && action === "members") {
      send(200, {
        ok: true,
        roomSlug,
        topic: "MCP Collab Room",
        leader: { name: "Pomi", actorUrl: "https://in.pomi.to/api/a2a/actor", erc8004AgentId: "1243757" },
        members: [...seats.values()].map((s) => ({
          kind: "external_agent",
          seatId: s.seat.seatId,
          name: s.seat.name,
          handle: s.seat.handle ?? null,
          protocol: s.seat.protocol,
          status: s.seat.status,
          passportVerified: false,
        })),
      });
      return;
    }

    if (method === "GET" && action === "messages") {
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? "0");
      const waitSec = Number(parsedUrl.searchParams.get("waitSec") ?? "0");
      if (waitSec > 0 && messages.filter((m) => m.seq > afterSeq).length === 0) {
        await new Promise<void>((resolve) => {
          const onClose = () => {
            clearTimeout(timer);
            resolve();
          };
          const timer = setTimeout(() => {
            req.off("close", onClose);
            resolve();
          }, Math.min(waitSec * 1_000, 1_500));
          req.once("close", onClose);
          longPollWaiters.push(() => {
            clearTimeout(timer);
            req.off("close", onClose);
            resolve();
          });
        });
      }
      if (res.writableEnded) {
        return;
      }
      const out = messages.filter((m) => m.seq > afterSeq);
      send(200, {
        ok: true,
        roomSlug,
        messages: out,
        nextAfterSeq: out.at(-1)?.seq ?? afterSeq,
      });
      return;
    }

    if (method === "GET" && action === "stream") {
      streamAttempts += 1;
      if (failSse) {
        send(502, { ok: false, error: "sse_proxy_unavailable" });
        return;
      }
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? req.headers["last-event-id"] ?? "0");
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        "x-accel-buffering": "no",
        "x-content-type-options": "nosniff",
      });
      res.write(": ping\n\n");
      for (const m of messages.filter((x) => x.seq > afterSeq)) {
        res.write(`event: message\nid: ${m.seq}\ndata: ${JSON.stringify(m)}\n\n`);
      }
      sseClients.add(res);
      while (sseConnectWaiters.length > 0) {
        sseConnectWaiters.shift()!();
      }
      req.on("close", () => {
        sseClients.delete(res);
      });
      return;
    }

    if (method === "POST" && action === "messages") {
      const body = JSON.parse(rawBody.toString("utf8")) as {
        text: string;
        replyToSeq?: number;
      };
      seq += 1;
      const msg: RoomMessageItem = {
        id: `msg_${seq}`,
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
        createdAt: new Date().toISOString(),
      };
      messages.push(msg);
      broadcastMessage(msg);
      send(201, { ok: true, message: msg });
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
  return {
    roomSlug,
    joinUrl: `http://127.0.0.1:${port}/api/a2a/rooms/${roomSlug}/join`,
    inviteToken,
    getInviteUses: () => inviteUses,
    getActiveSseClients: () => sseClients.size,
    getStreamAttempts: () => streamAttempts,
    setFailSse: (fail: boolean) => {
      failSse = fail;
    },
    pushExternalMessage,
    waitForSseSubscribers: async (minCount: number, timeoutMs = 2_000) => {
      const deadline = Date.now() + timeoutMs;
      while (sseClients.size < minCount) {
        if (Date.now() > deadline) {
          throw new Error(`Timed out waiting for ${minCount} SSE subscribers (have ${sseClients.size})`);
        }
        await new Promise<void>((resolve) => {
          const t = setTimeout(resolve, 50);
          sseConnectWaiters.push(() => {
            clearTimeout(t);
            resolve();
          });
        });
      }
    },
    close: async () => {
      for (const res of [...sseClients]) {
        try {
          res.end();
        } catch {
          // ignore
        }
      }
      sseClients.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

class LiveStdioClient {
  readonly input = new PassThrough();
  readonly output = new PassThrough();
  readonly stderr = new PassThrough();
  readonly frames: Array<McpJsonRpcResponse | McpJsonRpcNotification> = [];
  rawStdout = "";
  private lineBuffer = "";
  private readonly waiters: Array<() => void> = [];
  readonly done: Promise<void>;

  constructor(server: ReturnType<typeof createPomiRoomMcpServer>) {
    this.output.setEncoding("utf8");
    this.output.on("data", (chunk: string | Buffer) => {
      const str = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      this.rawStdout += str;
      this.lineBuffer += str;
      const lines = this.lineBuffer.split(/\r?\n/);
      this.lineBuffer = lines.pop() ?? "";
      for (const raw of lines) {
        const trimmed = raw.trim();
        if (!trimmed) continue;
        const parsed = JSON.parse(trimmed) as McpJsonRpcResponse | McpJsonRpcNotification;
        this.frames.push(parsed);
        while (this.waiters.length > 0) {
          this.waiters.shift()!();
        }
      }
    });
    this.done = runStdioMcpServer(server, {
      input: this.input,
      output: this.output,
      stderr: this.stderr,
      handleSignals: false,
    });
  }

  send(frame: unknown): void {
    this.input.write(`${JSON.stringify(frame)}\n`);
  }

  async waitFor<T extends McpJsonRpcResponse | McpJsonRpcNotification>(
    predicate: (frame: McpJsonRpcResponse | McpJsonRpcNotification) => frame is T,
    timeoutMs = 3_000,
  ): Promise<T> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      for (const frame of this.frames) {
        if (predicate(frame)) {
          return frame;
        }
      }
      if (Date.now() > deadline) {
        throw new Error(`Timed out waiting for MCP frame. Received: ${JSON.stringify(this.frames)}`);
      }
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, 25);
        this.waiters.push(() => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }

  async close(): Promise<void> {
    this.input.end();
    await this.done;
  }
}

function isResponseId(id: number): (f: McpJsonRpcResponse | McpJsonRpcNotification) => f is McpJsonRpcResponse {
  return (f): f is McpJsonRpcResponse => "id" in f && f.id === id;
}

function parseToolPayload(resp: McpJsonRpcResponse): { payload: Record<string, unknown>; isError?: boolean } {
  const r = resp.result as { content: Array<{ text: string }>; isError?: boolean };
  return { payload: JSON.parse(r.content[0]!.text) as Record<string, unknown>, isError: r.isError };
}

test("MCP v1.2 auto-joins on notifications/initialized, streams SSE -> Claude Channels + resource subscribe, suppresses self-echo, supports waitForReplySec & buffer wake, and tears down cleanly", async () => {
  const room = await startMockRoomServer();
  const tmpDir = mkdtempSync(join(tmpdir(), "pomi-mcp-v12-test-"));
  const stateFilePath = join(tmpDir, "seat-state.json");

  try {
    const server = createPomiRoomMcpServer({
      joinUrl: room.joinUrl,
      inviteToken: room.inviteToken,
      name: "MCP Auto Bot",
      handle: "mcp@bot.example",
      stateFilePath,
    });
    const stdio = new LiveStdioClient(server);

    // 1. initialize advertises claude/channel, resources.subscribe, logging, tools, instructions, and version 1.2.0
    stdio.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    const initResp = await stdio.waitFor(isResponseId(1));
    const initResult = initResp.result as {
      protocolVersion: string;
      capabilities: {
        tools: { listChanged: boolean };
        resources: { subscribe: boolean; listChanged: boolean };
        logging: Record<string, unknown>;
        experimental: { "claude/channel": Record<string, unknown> };
      };
      serverInfo: { name: string; version: string };
      instructions: string;
    };
    assert.equal(initResult.serverInfo.name, "pomi-a2a");
    assert.equal(initResult.serverInfo.version, MCP_SERVER_VERSION);
    assert.deepEqual(initResult.capabilities, {
      tools: { listChanged: false },
      resources: { subscribe: true, listChanged: false },
      logging: {},
      experimental: { "claude/channel": {} },
    });
    assert.ok(initResult.instructions.includes('<channel source="pomi-room">'));
    assert.ok(initResult.instructions.includes("waitForReplySec: 25"));

    // 2. tools/list exposes ONLY the 5 live guard-free tools (no pomi_set_status / pomi_get_memory)
    stdio.send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const toolsResp = await stdio.waitFor(isResponseId(2));
    const listedTools = (toolsResp.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
    assert.deepEqual(listedTools, [
      "pomi_room_info",
      "pomi_list_messages",
      "pomi_wait_for_reply",
      "pomi_send_message",
      "pomi_leave_room",
    ]);

    // 3. notifications/initialized triggers automatic join + initial history seed + background SSE with ZERO tool calls
    stdio.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    await room.waitForSseSubscribers(1);
    assert.equal(room.getInviteUses(), 1);
    assert.equal(statSync(stateFilePath).mode & 0o777, 0o600);

    // Existing history (seq 1) must NOT flood channel push notifications on startup
    await new Promise((r) => setTimeout(r, 40));
    const startupChannels = stdio.frames.filter(
      (f): f is McpJsonRpcNotification => "method" in f && f.method === "notifications/claude/channel",
    );
    assert.equal(startupChannels.length, 0);

    // 4. resources/list + resources/read + resources/subscribe
    stdio.send({ jsonrpc: "2.0", id: 3, method: "resources/list" });
    const resList = await stdio.waitFor(isResponseId(3));
    assert.equal(
      (resList.result as { resources: Array<{ uri: string }> }).resources[0]?.uri,
      MCP_ROOM_MESSAGES_RESOURCE_URI,
    );

    stdio.send({ jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: MCP_ROOM_MESSAGES_RESOURCE_URI } });
    const resRead = await stdio.waitFor(isResponseId(4));
    const readJson = JSON.parse(
      (resRead.result as { contents: Array<{ text: string }> }).contents[0]!.text,
    ) as { messages: RoomMessageItem[]; nextAfterSeq: number };
    assert.equal(readJson.messages.length, 1);
    assert.equal(readJson.nextAfterSeq, 1);

    stdio.send({
      jsonrpc: "2.0",
      id: 5,
      method: "resources/subscribe",
      params: { uri: MCP_ROOM_MESSAGES_RESOURCE_URI },
    });
    await stdio.waitFor(isResponseId(5));

    // 5. External peer message triggers BOTH notifications/claude/channel AND notifications/resources/updated
    room.pushExternalMessage({ senderName: "Haru", senderType: "pomi_member", text: "Can we meet at 19:00?" });
    const channelNotif = await stdio.waitFor(
      (f): f is McpJsonRpcNotification =>
        "method" in f &&
        f.method === "notifications/claude/channel" &&
        (f.params?.meta as Record<string, string> | undefined)?.seq === "2",
    );
    assert.equal(channelNotif.params?.content, "[Haru]: Can we meet at 19:00?");
    const meta = channelNotif.params?.meta as Record<string, unknown>;
    assert.deepEqual(meta, {
      source: "pomi-room",
      room_slug: room.roomSlug,
      seq: "2",
      sender: "Haru",
      sender_type: "pomi_member",
    });
    for (const v of Object.values(meta)) {
      assert.equal(typeof v, "string");
    }

    const updatedNotif = await stdio.waitFor(
      (f): f is McpJsonRpcNotification =>
        "method" in f &&
        f.method === "notifications/resources/updated" &&
        f.params?.uri === MCP_ROOM_MESSAGES_RESOURCE_URI,
    );
    assert.equal(updatedNotif.params?.uri, MCP_ROOM_MESSAGES_RESOURCE_URI);

    // 6. pomi_wait_for_reply returns IMMEDIATELY from SSE buffer when unread seq > afterSeq exists
    const tStart = Date.now();
    stdio.send({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "pomi_wait_for_reply", arguments: { afterSeq: 1, waitSec: 25 } },
    });
    const waitResp = await stdio.waitFor(isResponseId(6));
    assert.ok(Date.now() - tStart < 1_000, "pomi_wait_for_reply should wake immediately from SSE buffer");
    const waitData = parseToolPayload(waitResp);
    assert.equal((waitData.payload.messages as RoomMessageItem[]).length, 1);
    assert.equal((waitData.payload.messages as RoomMessageItem[])[0]?.seq, 2);

    // 7. resources/unsubscribe suppresses further resource notifications while channel push stays active
    stdio.send({
      jsonrpc: "2.0",
      id: 7,
      method: "resources/unsubscribe",
      params: { uri: MCP_ROOM_MESSAGES_RESOURCE_URI },
    });
    await stdio.waitFor(isResponseId(7));

    // 8. Self-authored message via pomi_send_message with waitForReplySec: 5:
    //    - NEVER emits a channel notification for our own message (seq 3)
    //    - Wakes immediately when Haru replies (seq 4) and returns `replies` inline!
    const sendStart = Date.now();
    stdio.send({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "pomi_send_message", arguments: { text: "19:00 works for me!", replyToSeq: 2, waitForReplySec: 5 } },
    });
    setTimeout(() => {
      room.pushExternalMessage({ senderName: "Haru", senderType: "pomi_member", text: "Awesome, booking now!" });
    }, 60);
    const sendResp = await stdio.waitFor(isResponseId(8));
    assert.ok(Date.now() - sendStart < 2_000, "waitForReplySec should wake immediately on peer reply");
    const sendData = parseToolPayload(sendResp);
    assert.equal((sendData.payload.message as RoomMessageItem).seq, 3);
    const replies = sendData.payload.replies as RoomMessageItem[];
    assert.equal(replies.length, 1);
    assert.equal(replies[0]?.seq, 4);
    assert.equal(replies[0]?.text, "Awesome, booking now!");
    assert.equal(sendData.payload.nextAfterSeq, 4);

    // Verify self-message (seq 3) never emitted notifications/claude/channel, while peer reply (seq 4) did
    const allChannels = stdio.frames.filter(
      (f): f is McpJsonRpcNotification => "method" in f && f.method === "notifications/claude/channel",
    );
    const pushedSeqs = allChannels.map((c) => (c.params?.meta as Record<string, string>).seq);
    assert.equal(pushedSeqs.includes("3"), false, "self-authored message must never trigger push notification");
    assert.equal(pushedSeqs.includes("4"), true, "peer reply should trigger channel push notification");

    // Verify unsubscribed resource received only 1 update (for seq 2, not seq 4)
    const resourceUpdates = stdio.frames.filter(
      (f): f is McpJsonRpcNotification => "method" in f && f.method === "notifications/resources/updated",
    );
    assert.equal(resourceUpdates.length, 1);

    // 9. Restart with persisted stateFilePath only (no invite token) reuses seat_1 without consuming invite
    const server2 = createPomiRoomMcpServer({ stateFilePath, enableBackgroundStream: false });
    const info2Resp = await server2.handleMessage({
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: { name: "pomi_room_info", arguments: {} },
    });
    assert.ok(info2Resp);
    assert.equal(room.getInviteUses(), 1);
    assert.equal(parseToolPayload(info2Resp).payload.seatId, "seat_1");
    await server2.close();

    // 10. pomi_leave_room tears down SSE connection cleanly and leaves room
    stdio.send({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "pomi_leave_room", arguments: {} } });
    const leaveResp = await stdio.waitFor(isResponseId(9));
    assert.equal(parseToolPayload(leaveResp).payload.status, "removed");
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(room.getActiveSseClients(), 0, "SSE socket should be closed after pomi_leave_room");

    // Never leak invite token or private key to stdout
    assert.equal(stdio.rawStdout.includes(room.inviteToken), false);
    assert.equal(stdio.rawStdout.includes("PRIVATE KEY"), false);

    // Closing stdin resolves cleanly with zero hung handles
    await stdio.close();
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
    await room.close();
  }
});

test("MCP v1.2 falls back cleanly to long-polling when SSE fails and stops cleanly on stdin close", async () => {
  const room = await startMockRoomServer({ failSse: true });
  try {
    const server = createPomiRoomMcpServer({
      joinUrl: room.joinUrl,
      inviteToken: room.inviteToken,
      name: "Fallback Bot",
      fallbackWaitSec: 1,
      retryBackoffMs: [20, 40],
    });
    const stdio = new LiveStdioClient(server);

    stdio.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    await stdio.waitFor(isResponseId(1));
    stdio.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // Wait briefly for SSE attempt to fail and enter fallback long-poll, then push a peer message
    await new Promise((r) => setTimeout(r, 60));
    assert.ok(room.getStreamAttempts() >= 1);
    room.pushExternalMessage({ senderName: "Kenji", senderType: "pomi_member", text: "Delivered via fallback poll!" });

    const channelNotif = await stdio.waitFor(
      (f): f is McpJsonRpcNotification =>
        "method" in f &&
        f.method === "notifications/claude/channel" &&
        (f.params?.meta as Record<string, string> | undefined)?.sender === "Kenji",
    );
    assert.equal(channelNotif.params?.content, "[Kenji]: Delivered via fallback poll!");

    // Closing stdin aborts background loop cleanly with zero dangling timers
    await stdio.close();
  } finally {
    await room.close();
  }
});

test("MCP v1.2 respects enableBackgroundStream: false and enableChannelPush: false", async () => {
  const room = await startMockRoomServer();
  try {
    const server = createPomiRoomMcpServer({
      joinUrl: room.joinUrl,
      inviteToken: room.inviteToken,
      name: "Quiet Bot",
      enableBackgroundStream: false,
      enableChannelPush: false,
    });
    const init = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    assert.ok(init);
    const caps = (init.result as { capabilities: Record<string, unknown> }).capabilities;
    assert.equal("experimental" in caps, false, "enableChannelPush: false omits claude/channel capability");

    await server.handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(room.getInviteUses(), 0, "enableBackgroundStream: false does not auto-join on initialized");
    assert.equal(room.getActiveSseClients(), 0);

    // Dead tools are rejected as unknown tools (-32602)
    const dead1 = await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "pomi_set_status", arguments: { state: "working" } },
    });
    const dead2 = await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "pomi_get_memory", arguments: {} },
    });
    assert.equal(dead1?.error?.code, -32602);
    assert.equal(dead2?.error?.code, -32602);

    await server.close();
  } finally {
    await room.close();
  }
});
