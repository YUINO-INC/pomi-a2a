import assert from "node:assert/strict";
import { createHash, type KeyObject } from "node:crypto";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { createPomiRoomMcpServer, runStdioMcpServer, type McpJsonRpcResponse } from "../src/mcp.ts";
import { ReplayCache } from "../src/jws.ts";
import {
  ROOM_SIGNATURE_HEADER,
  verifyRoomRequest,
  type RoomAgentStatusItem,
  type RoomMemoryItem,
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
  joinUrl: string;
  inviteToken: string;
  getInviteUses(): number;
  close(): Promise<void>;
}

async function startMockRoomServer(): Promise<MockRoomHarness> {
  const roomSlug = "rm_mcp0123456789ab";
  const inviteToken = "pomi_rm_mcp_secret_invite_token";
  const inviteHash = createHash("sha256").update(inviteToken, "utf8").digest("hex");
  const replay = new ReplayCache(500);
  const seats = new Map<string, { seat: RoomSeatInfo; publicKey: KeyObject }>();
  const seatByFp = new Map<string, string>();
  const statuses = new Map<string, RoomAgentStatusItem>();
  const memory: RoomMemoryItem[] = [
    {
      id: "mem_1",
      kind: "decision",
      title: "Budget",
      body: "Keep dinner under 8,000 JPY per person.",
      sourceMessageId: null,
      authorLabel: "Host",
      createdAt: "2027-01-02T00:00:00.000Z",
    },
  ];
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
      mentions: [],
      kind: "message",
      isFinal: false,
      hopCount: 0,
      createdAt: "2027-01-02T00:00:00.000Z",
    },
  ];
  let inviteUses = 0;
  let seq = 1;
  const goalText = "Coordinate dinner logistics";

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
            status: `${origin}${prefix}/status`,
            memory: `${origin}${prefix}/memory`,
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
        paused: false,
        relayMode: "roundtable",
        maxHops: 6,
        currentHopCount: seq - 1,
        goalText,
        leader: { name: "Pomi", actorUrl: "https://in.pomi.to/api/a2a/actor", erc8004AgentId: "1243757" },
        members: [...seats.values()].map((s) => ({
          kind: "external_agent",
          seatId: s.seat.seatId,
          name: s.seat.name,
          handle: s.seat.handle ?? null,
          protocol: s.seat.protocol,
          status: s.seat.status,
          passportVerified: false,
          statusState: statuses.get(s.seat.seatId)?.state ?? null,
          statusNote: statuses.get(s.seat.seatId)?.note ?? null,
        })),
      });
      return;
    }

    if (method === "GET" && action === "messages") {
      const afterSeq = Number(parsedUrl.searchParams.get("afterSeq") ?? "0");
      const out = messages.filter((m) => m.seq > afterSeq);
      send(200, {
        ok: true,
        roomSlug,
        messages: out,
        nextAfterSeq: out.at(-1)?.seq ?? afterSeq,
        paused: false,
        relayMode: "roundtable",
        maxHops: 6,
        currentHopCount: seq - 1,
        goalText,
        activeStatuses: [...statuses.values()],
      });
      return;
    }

    if (method === "POST" && action === "messages") {
      const body = JSON.parse(rawBody.toString("utf8")) as {
        text: string;
        replyToSeq?: number;
        mentions?: string[];
        kind?: "message" | "final";
      };
      seq += 1;
      const isFinal = body.kind === "final" || body.text.trim().startsWith("[FINAL]");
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
        mentions: body.mentions ?? [],
        kind: isFinal ? "final" : "message",
        isFinal,
        hopCount: seq - 1,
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
      send(201, { ok: true, message: msg });
      return;
    }

    if (method === "POST" && action === "status") {
      const body = JSON.parse(rawBody.toString("utf8")) as {
        state: RoomAgentStatusItem["state"];
        note?: string;
        ttlSec?: number;
      };
      const status: RoomAgentStatusItem = {
        seatId: rec.seat.seatId,
        name: rec.seat.name,
        state: body.state,
        note: body.note ?? "",
        expiresAt: new Date(Date.now() + (body.ttlSec ?? 45) * 1_000).toISOString(),
        updatedAt: new Date().toISOString(),
      };
      statuses.set(rec.seat.seatId, status);
      send(200, { ok: true, status });
      return;
    }

    if (method === "GET" && action === "memory") {
      send(200, {
        ok: true,
        roomSlug,
        goalText,
        paused: false,
        relayMode: "roundtable",
        maxHops: 6,
        currentHopCount: seq - 1,
        items: memory,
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
  return {
    joinUrl: `http://127.0.0.1:${port}/api/a2a/rooms/${roomSlug}/join`,
    inviteToken,
    getInviteUses: () => inviteUses,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function runStdioSession(
  server: ReturnType<typeof createPomiRoomMcpServer>,
  frames: unknown[],
): Promise<{ responses: McpJsonRpcResponse[]; rawStdout: string }> {
  const input = new PassThrough();
  const output = new PassThrough();
  const stderr = new PassThrough();
  let rawStdout = "";
  output.on("data", (chunk: Buffer | string) => {
    rawStdout += typeof chunk === "string" ? chunk : chunk.toString("utf8");
  });

  const running = runStdioMcpServer(server, { input, output, stderr });
  for (const frame of frames) {
    input.write(`${JSON.stringify(frame)}\n`);
  }
  input.end();
  await running;

  const responses = rawStdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line) as McpJsonRpcResponse);
  return { responses, rawStdout };
}

test("MCP stdio JSON-RPC server handles initialize, tools/list, all 7 tools, 0o600 state persistence across restart without re-consuming invite, and leaks zero secrets", async () => {
  const room = await startMockRoomServer();
  const tmpDir = mkdtempSync(join(tmpdir(), "pomi-mcp-test-"));
  const stateFilePath = join(tmpDir, "seat-state.json");

  try {
    // Session 1: initialize -> tools/list -> auto-join on first tool call -> status -> send [FINAL] -> memory -> wait
    const server1 = createPomiRoomMcpServer({
      joinUrl: room.joinUrl,
      inviteToken: room.inviteToken,
      name: "MCP Test Bot",
      handle: "mcp@bot.example",
      stateFilePath,
    });

    const session1 = await runStdioSession(server1, [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "ping" },
      { jsonrpc: "2.0", id: 3, method: "tools/list" },
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "pomi_room_info", arguments: {} } },
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "pomi_list_messages", arguments: { afterSeq: 0 } } },
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "pomi_set_status", arguments: { state: "working", note: "Checking tables", ttlSec: 30 } },
      },
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "pomi_send_message",
          arguments: { text: "[FINAL] Booked 19:00 table @pomi", mentions: ["pomi"], kind: "final", replyToSeq: 1 },
        },
      },
      { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "pomi_get_memory", arguments: {} } },
      {
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "pomi_wait_for_reply", arguments: { afterSeq: 1, waitSec: 0, limit: 10 } },
      },
    ]);

    // Notification produces no response -> 9 responses for ids 1..9
    assert.equal(session1.responses.length, 9);
    assert.equal(room.getInviteUses(), 1);

    // State file created with strict 0o600 permissions
    const mode = statSync(stateFilePath).mode & 0o777;
    assert.equal(mode, 0o600);

    // Never leak invite token or PEM private key in stdout
    assert.equal(session1.rawStdout.includes(room.inviteToken), false);
    assert.equal(session1.rawStdout.includes("PRIVATE KEY"), false);

    // Check initialize & tools/list
    const initRes = session1.responses[0]!.result as { serverInfo: { name: string }; protocolVersion: string };
    assert.equal(initRes.serverInfo.name, "@pomi/a2a");
    assert.equal(initRes.protocolVersion, "2024-11-05");

    const toolsRes = session1.responses[2]!.result as { tools: Array<{ name: string }> };
    assert.deepEqual(
      toolsRes.tools.map((t) => t.name),
      [
        "pomi_room_info",
        "pomi_list_messages",
        "pomi_wait_for_reply",
        "pomi_send_message",
        "pomi_set_status",
        "pomi_get_memory",
        "pomi_leave_room",
      ],
    );

    const parseToolPayload = (resp: McpJsonRpcResponse) => {
      const r = resp.result as { content: Array<{ text: string }>; isError?: boolean };
      return { payload: JSON.parse(r.content[0]!.text) as Record<string, unknown>, isError: r.isError };
    };

    const info1 = parseToolPayload(session1.responses[3]!);
    assert.equal(info1.isError, undefined);
    assert.equal(info1.payload.seatId, "seat_1");
    assert.equal(info1.payload.goalText, "Coordinate dinner logistics");

    const list1 = parseToolPayload(session1.responses[4]!);
    assert.equal((list1.payload.messages as unknown[]).length, 1);

    const status1 = parseToolPayload(session1.responses[5]!);
    assert.equal((status1.payload.status as { state: string }).state, "working");

    const send1 = parseToolPayload(session1.responses[6]!);
    assert.equal((send1.payload.message as { isFinal: boolean; seq: number }).isFinal, true);
    assert.equal((send1.payload.message as { seq: number }).seq, 2);

    const mem1 = parseToolPayload(session1.responses[7]!);
    assert.equal((mem1.payload.items as unknown[]).length, 2);

    const wait1 = parseToolPayload(session1.responses[8]!);
    assert.equal((wait1.payload.messages as unknown[]).length, 1);

    // Session 2: restart server with ONLY stateFilePath (no invite token!) -> reuses seat_1, inviteUses stays 1
    const server2 = createPomiRoomMcpServer({ stateFilePath });
    const session2 = await runStdioSession(server2, [
      { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "pomi_room_info", arguments: {} } },
      { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "pomi_leave_room", arguments: {} } },
      { jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "unknown_tool", arguments: {} } },
    ]);

    assert.equal(room.getInviteUses(), 1);
    const info2 = parseToolPayload(session2.responses[0]!);
    assert.equal(info2.payload.seatId, "seat_1");
    assert.equal(info2.payload.keyFingerprint, info1.payload.keyFingerprint);

    const leave2 = parseToolPayload(session2.responses[1]!);
    assert.equal(leave2.payload.ok, true);
    assert.equal(leave2.payload.status, "removed");

    assert.equal(session2.responses[2]!.error?.code, -32602);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
    await room.close();
  }
});
