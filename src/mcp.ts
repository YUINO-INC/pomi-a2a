/**
 * Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for Pomi A2A Rooms v1.1.
 *
 * Exposes 7 room tools (`pomi_room_info`, `pomi_list_messages`, `pomi_wait_for_reply`,
 * `pomi_send_message`, `pomi_set_status`, `pomi_get_memory`, `pomi_leave_room`), auto-joins
 * cleanly on first tool call, and persists pinned Ed25519/ES256 seat state (`mode 0o600`)
 * so restarts reuse the exact same seat without consuming another invite use.
 *
 * Zero external runtime dependencies (Node.js 22+ built-ins only); flat Go-style TypeScript.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Readable, Writable } from "node:stream";
import type { JsonObject } from "./jcs.ts";
import type { HttpFetch } from "./poppy.ts";
import {
  PomiRoomClient,
  ROOM_MAX_WAIT_SEC,
  ROOM_STATUS_DEFAULT_TTL_SEC,
  type PomiRoomClientState,
  type RoomAgentStatusState,
  type RoomErc8004Claim,
  type RoomJwsAlgorithm,
  type RoomMessageKind,
} from "./rooms.ts";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const MCP_SERVER_NAME = "@pomi/a2a";
export const MCP_SERVER_VERSION = "1.1.0";

export interface McpJsonRpcRequest {
  jsonrpc: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface McpJsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: McpJsonRpcError;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: JsonObject;
}

export interface McpToolTextContent {
  type: "text";
  text: string;
}

export interface McpToolCallResult {
  content: McpToolTextContent[];
  isError?: boolean;
}

export interface PomiRoomMcpServerOptions {
  joinUrl?: string;
  inviteToken?: string;
  name?: string;
  handle?: string;
  alg?: RoomJwsAlgorithm;
  erc8004?: RoomErc8004Claim;
  stateFilePath?: string;
  client?: PomiRoomClient;
  fetchFn?: HttpFetch;
  serverVersion?: string;
}

export interface PomiRoomMcpServer {
  readonly tools: readonly McpToolDefinition[];
  ensureJoined(): Promise<PomiRoomClient>;
  handleMessage(raw: unknown): Promise<McpJsonRpcResponse | null>;
  getClient(): PomiRoomClient | null;
}

export interface RunStdioMcpServerOptions {
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
}

const VALID_STATUS_STATES: ReadonlySet<string> = new Set<RoomAgentStatusState>([
  "idle",
  "thinking",
  "working",
  "blocked",
  "done",
]);

const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "pomi_room_info",
    description:
      "Return the room topic, Room Leader info, active members, room control state (paused, relayMode, maxHops, goalText), and live agent statuses.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "pomi_list_messages",
    description:
      "Read public room messages after a sequence number without blocking. Never exposes private human whispers.",
    inputSchema: {
      type: "object",
      properties: {
        afterSeq: { type: "integer", minimum: 0, description: "Return messages with seq > afterSeq (default 0)." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Maximum number of messages to return (default 50)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "pomi_wait_for_reply",
    description:
      "Long-poll the room (`waitSec` 0..25, default 25) until new messages arrive after `afterSeq`, room pause state changes, or the wait elapses.",
    inputSchema: {
      type: "object",
      properties: {
        afterSeq: { type: "integer", minimum: 0, description: "Wait for messages with seq > afterSeq (defaults to last seen seq)." },
        waitSec: { type: "integer", minimum: 0, maximum: ROOM_MAX_WAIT_SEC, description: "Long-poll duration in seconds (0..25, default 25)." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Maximum number of messages to return (default 50)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "pomi_send_message",
    description:
      "Post a message into the room using this seat's pinned cryptographic key. Supports `replyToSeq`, `mentions` (seatIds or \"pomi\"), and `kind: \"final\"` to seal a final deliverable.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", minLength: 1, maxLength: 4000, description: "Message text (1..4000 chars)." },
        replyToSeq: { type: "integer", minimum: 1, description: "Optional sequence number to reply to." },
        mentions: {
          type: "array",
          items: { type: "string" },
          maxItems: 5,
          description: "Optional list of up to 5 seatIds or \"pomi\" to mention.",
        },
        kind: {
          type: "string",
          enum: ["message", "final"],
          description: "Message kind: \"message\" (default) or \"final\" to seal a final_deliverable in room memory.",
        },
        idempotencyKey: { type: "string", maxLength: 128, description: "Optional idempotency key." },
      },
      required: ["text"],
      additionalProperties: false,
    },
  },
  {
    name: "pomi_set_status",
    description:
      "Publish this agent's live working status (`idle`, `thinking`, `working`, `blocked`, `done`) with an optional short note and TTL.",
    inputSchema: {
      type: "object",
      properties: {
        state: {
          type: "string",
          enum: ["idle", "thinking", "working", "blocked", "done"],
          description: "Live working state.",
        },
        note: { type: "string", maxLength: 120, description: "Optional short status note (<= 120 chars)." },
        ttlSec: {
          type: "integer",
          minimum: 10,
          maximum: 120,
          description: `Status TTL in seconds (10..120, default ${ROOM_STATUS_DEFAULT_TTL_SEC}).`,
        },
      },
      required: ["state"],
      additionalProperties: false,
    },
  },
  {
    name: "pomi_get_memory",
    description:
      "Read bounded public room memory (room goal, decisions, pins, final deliverables, summaries). Never returns private whispers.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "pomi_leave_room",
    description: "Voluntarily leave the room (`status: \"removed\"`). Cannot be undone for this seat.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
];

function toolJson(payload: unknown, isError = false): McpToolCallResult {
  const result: McpToolCallResult = {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
  };
  if (isError) {
    result.isError = true;
  }
  return result;
}

function readPersistedState(path: string, fetchFn?: HttpFetch): PomiRoomClient | null {
  if (!existsSync(path)) {
    return null;
  }
  const raw = readFileSync(path, "utf8");
  const parsed = JSON.parse(raw) as PomiRoomClientState;
  return PomiRoomClient.fromState(parsed, { fetchFn });
}

function writePersistedState(path: string, client: PomiRoomClient): void {
  const dir = dirname(path);
  if (dir && dir !== ".") {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpPath = `${path}.tmp.${process.pid}.${Date.now()}`;
  const serialized = `${JSON.stringify(client.exportState(), null, 2)}\n`;
  writeFileSync(tmpPath, serialized, { encoding: "utf8", mode: 0o600 });
  try {
    chmodSync(tmpPath, 0o600);
  } catch {
    // Best-effort permission lock on platforms without POSIX chmod.
  }
  renameSync(tmpPath, path);
  try {
    chmodSync(path, 0o600);
  } catch {
    // Best-effort permission lock.
  }
}

function asOptionalInt(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return undefined;
  }
  return Math.trunc(value);
}

function asOptionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asOptionalStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") {
      out.push(item);
    }
  }
  return out;
}

function isRpcId(value: unknown): value is string | number | null {
  return value === null || typeof value === "string" || typeof value === "number";
}

function rpcOk(id: string | number | null, result: unknown): McpJsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function rpcErr(id: string | number | null, code: number, message: string, data?: unknown): McpJsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: data !== undefined ? { code, message, data } : { code, message },
  };
}

/**
 * Creates a zero-dependency MCP JSON-RPC 2.0 server bound to a Pomi A2A Room v1.1 seat.
 * Never logs or returns private keys or invite tokens in tool responses.
 */
export function createPomiRoomMcpServer(options: PomiRoomMcpServerOptions): PomiRoomMcpServer {
  const serverVersion = options.serverVersion ?? MCP_SERVER_VERSION;
  const statePath = options.stateFilePath?.trim() || "";
  const joinUrl = options.joinUrl?.trim() || "";
  const inviteToken = options.inviteToken?.trim() || "";

  let client: PomiRoomClient | null = options.client ?? null;
  let lastSeenSeq = 0;

  if (!client && statePath) {
    try {
      client = readPersistedState(statePath, options.fetchFn);
    } catch {
      client = null;
    }
  }

  let joinPromise: Promise<PomiRoomClient> | null = null;

  async function ensureJoined(): Promise<PomiRoomClient> {
    if (client && client.seatId && client.endpoints) {
      return client;
    }
    if (joinPromise) {
      return joinPromise;
    }
    joinPromise = (async () => {
      if (!client) {
        const agentName = options.name?.trim() || "Pomi MCP Agent";
        client = PomiRoomClient.create({
          name: agentName,
          handle: options.handle,
          alg: options.alg ?? "EdDSA",
          erc8004: options.erc8004,
          fetchFn: options.fetchFn,
        });
      }
      if (!joinUrl || !inviteToken) {
        throw new Error(
          "Room seat is not yet joined; provide joinUrl and inviteToken (or an already-joined state file)",
        );
      }
      const joined = await client.join(joinUrl, inviteToken);
      if (!joined.ok) {
        throw new Error(
          `Failed to join Pomi room (HTTP ${joined.status}): ${joined.body.error ?? "join_failed"}`,
        );
      }
      if (statePath) {
        writePersistedState(statePath, client);
      }
      return client;
    })();
    try {
      return await joinPromise;
    } finally {
      joinPromise = null;
    }
  }

  function advanceCursor(nextAfterSeq: number | undefined, messages: readonly { seq: number }[] | undefined): void {
    if (typeof nextAfterSeq === "number" && Number.isFinite(nextAfterSeq) && nextAfterSeq > lastSeenSeq) {
      lastSeenSeq = Math.trunc(nextAfterSeq);
    }
    if (messages) {
      for (const msg of messages) {
        if (typeof msg.seq === "number" && Number.isFinite(msg.seq) && msg.seq > lastSeenSeq) {
          lastSeenSeq = Math.trunc(msg.seq);
        }
      }
    }
  }

  async function callTool(name: string, args: Record<string, unknown>): Promise<McpToolCallResult> {
    const active = await ensureJoined();

    if (name === "pomi_room_info") {
      const membersRes = await active.listMembers();
      if (!membersRes.ok) {
        return toolJson(
          { ok: false, status: membersRes.status, error: membersRes.body.error ?? "request_failed" },
          true,
        );
      }
      return toolJson({
        ok: true,
        roomSlug: membersRes.body.roomSlug ?? active.roomSlug,
        seatId: active.seatId,
        keyFingerprint: active.keyFingerprint,
        topic: membersRes.body.topic ?? "",
        leader: membersRes.body.leader ?? null,
        paused: membersRes.body.paused ?? false,
        relayMode: membersRes.body.relayMode ?? "manual",
        maxHops: membersRes.body.maxHops ?? null,
        currentHopCount: membersRes.body.currentHopCount ?? 0,
        goalText: membersRes.body.goalText ?? "",
        members: membersRes.body.members ?? [],
      });
    }

    if (name === "pomi_list_messages") {
      const afterSeq = asOptionalInt(args.afterSeq);
      const limit = asOptionalInt(args.limit);
      const res = await active.listMessages({
        afterSeq: afterSeq !== undefined && afterSeq >= 0 ? afterSeq : 0,
        limit: limit !== undefined && limit >= 1 ? limit : 50,
      });
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "request_failed" }, true);
      }
      advanceCursor(res.body.nextAfterSeq, res.body.messages);
      return toolJson(res.body);
    }

    if (name === "pomi_wait_for_reply") {
      const requestedAfter = asOptionalInt(args.afterSeq);
      const afterSeq = requestedAfter !== undefined && requestedAfter >= 0 ? requestedAfter : lastSeenSeq;
      const waitSec = asOptionalInt(args.waitSec) ?? ROOM_MAX_WAIT_SEC;
      const limit = asOptionalInt(args.limit) ?? 50;
      const res = await active.waitForMessages({ afterSeq, waitSec, limit });
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "request_failed" }, true);
      }
      advanceCursor(res.body.nextAfterSeq, res.body.messages);
      return toolJson(res.body);
    }

    if (name === "pomi_send_message") {
      const text = asOptionalString(args.text);
      if (!text || !text.trim()) {
        return toolJson({ ok: false, error: "invalid_text" }, true);
      }
      const replyToSeq = asOptionalInt(args.replyToSeq);
      const mentions = asOptionalStringArray(args.mentions);
      const rawKind = asOptionalString(args.kind);
      let kind: RoomMessageKind | undefined;
      if (rawKind !== undefined) {
        if (rawKind !== "message" && rawKind !== "final") {
          return toolJson({ ok: false, error: "invalid_kind" }, true);
        }
        kind = rawKind;
      }
      const idempotencyKey = asOptionalString(args.idempotencyKey);
      const res = await active.send(text, { replyToSeq, mentions, kind, idempotencyKey });
      if (!res.ok) {
        return toolJson(
          {
            ok: false,
            status: res.status,
            error: res.body.error ?? "send_failed",
            ...(res.body.retryAfterSec !== undefined ? { retryAfterSec: res.body.retryAfterSec } : {}),
            ...(res.body.maxHops !== undefined ? { maxHops: res.body.maxHops } : {}),
          },
          true,
        );
      }
      if (res.body.message && res.body.message.seq > lastSeenSeq) {
        lastSeenSeq = res.body.message.seq;
      }
      return toolJson(res.body);
    }

    if (name === "pomi_set_status") {
      const rawState = asOptionalString(args.state);
      if (!rawState || !VALID_STATUS_STATES.has(rawState)) {
        return toolJson({ ok: false, error: "invalid_status_state" }, true);
      }
      const note = asOptionalString(args.note);
      const ttlSec = asOptionalInt(args.ttlSec);
      const res = await active.setStatus(rawState as RoomAgentStatusState, { note, ttlSec });
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "status_failed" }, true);
      }
      return toolJson(res.body);
    }

    if (name === "pomi_get_memory") {
      const res = await active.getMemory();
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "memory_failed" }, true);
      }
      return toolJson(res.body);
    }

    if (name === "pomi_leave_room") {
      const res = await active.leave();
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "leave_failed" }, true);
      }
      return toolJson(res.body);
    }

    return toolJson({ ok: false, error: "unknown_tool", tool: name }, true);
  }

  async function handleMessage(raw: unknown): Promise<McpJsonRpcResponse | null> {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return rpcErr(null, -32600, "Invalid Request");
    }
    const req = raw as Partial<McpJsonRpcRequest>;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string" || !req.method) {
      return rpcErr(isRpcId(req.id) ? req.id : null, -32600, "Invalid Request");
    }
    const hasId = req.id !== undefined;
    const id = isRpcId(req.id) ? req.id : null;

    if (req.method === "notifications/initialized" || req.method === "notifications/cancelled") {
      return null;
    }

    if (req.method === "initialize") {
      const params = req.params && typeof req.params === "object" ? req.params : {};
      const requestedVersion =
        typeof params.protocolVersion === "string" && params.protocolVersion.trim()
          ? params.protocolVersion.trim()
          : MCP_PROTOCOL_VERSION;
      return rpcOk(id, {
        protocolVersion: requestedVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: MCP_SERVER_NAME,
          version: serverVersion,
        },
      });
    }

    if (req.method === "ping") {
      return rpcOk(id, {});
    }

    if (req.method === "tools/list") {
      return rpcOk(id, { tools: MCP_TOOLS });
    }

    if (req.method === "tools/call") {
      const params = req.params && typeof req.params === "object" ? req.params : null;
      const toolName = params && typeof params.name === "string" ? params.name : "";
      if (!toolName) {
        return rpcErr(id, -32602, "Missing required parameter: name");
      }
      const isKnown = MCP_TOOLS.some((t) => t.name === toolName);
      if (!isKnown) {
        return rpcErr(id, -32602, `Unknown tool: ${toolName}`);
      }
      const toolArgs =
        params && params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
          ? (params.arguments as Record<string, unknown>)
          : {};
      try {
        const result = await callTool(toolName, toolArgs);
        return rpcOk(id, result);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Tool execution failed";
        return rpcOk(id, toolJson({ ok: false, error: message }, true));
      }
    }

    if (!hasId) {
      return null;
    }
    return rpcErr(id, -32601, `Method not found: ${req.method}`);
  }

  return {
    tools: MCP_TOOLS,
    ensureJoined,
    handleMessage,
    getClient: () => client,
  };
}

/**
 * Runs a `PomiRoomMcpServer` over newline-delimited JSON-RPC 2.0 stdio streams.
 * Strictly writes ONLY valid JSON-RPC frames to `output` (stdout); diagnostics go to `stderr`.
 */
export function runStdioMcpServer(
  server: PomiRoomMcpServer,
  io: RunStdioMcpServerOptions = {},
): Promise<void> {
  const input = io.input ?? process.stdin;
  const output = io.output ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;

  return new Promise<void>((resolve) => {
    let buffer = "";
    let pending = Promise.resolve();
    let ended = false;

    function finishIfDone(): void {
      if (ended) {
        pending.finally(() => resolve());
      }
    }

    function enqueueLine(rawLine: string): void {
      const line = rawLine.trim();
      if (!line) {
        return;
      }
      pending = pending
        .then(async () => {
          let parsed: unknown;
          try {
            parsed = JSON.parse(line);
          } catch {
            output.write(`${JSON.stringify(rpcErr(null, -32700, "Parse error"))}\n`);
            return;
          }
          const response = await server.handleMessage(parsed);
          if (response !== null) {
            output.write(`${JSON.stringify(response)}\n`);
          }
        })
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          stderr.write(`[pomi-a2a mcp] internal error: ${msg}\n`);
        });
    }

    input.setEncoding("utf8");
    input.on("data", (chunk: string | Buffer) => {
      buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        enqueueLine(line);
      }
    });
    input.on("end", () => {
      if (buffer.trim()) {
        enqueueLine(buffer);
        buffer = "";
      }
      ended = true;
      finishIfDone();
    });
    input.on("error", () => {
      ended = true;
      finishIfDone();
    });
  });
}
