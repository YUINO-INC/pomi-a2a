/**
 * Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for Pomi A2A Rooms.
 *
 * Features:
 * - Automatic background join + SSE listener (`GET /stream` with bounded-backoff long-poll fallback)
 *   started on `notifications/initialized`, keeping a bounded 200-message ring buffer.
 * - Dual standards-compliant push notifications over serialized stdio:
 *   1. Claude Code Channels (`notifications/claude/channel`, opt-out via `enableChannelPush: false`)
 *   2. Standard MCP Resource subscriptions (`pomi://room/messages` -> `notifications/resources/updated`)
 * - Self-message filtering (`seatId` match) so agents never trigger echo loops.
 * - 5 live guard-free tools (`pomi_room_info`, `pomi_list_messages`, `pomi_wait_for_reply`,
 *   `pomi_send_message` with `waitForReplySec`, `pomi_leave_room`).
 * - Atomic `mode 0o600` seat state persistence across restarts without re-consuming invites.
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
  type PomiRoomClientState,
  type RoomErc8004Claim,
  type RoomJwsAlgorithm,
  type RoomMessageItem,
} from "./rooms.ts";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const MCP_SERVER_NAME = "pomi-a2a";
export const MCP_SERVER_VERSION = "1.2.0";
export const MCP_ROOM_MESSAGES_RESOURCE_URI = "pomi://room/messages";

const MESSAGE_RING_BUFFER_MAX = 200;
const SSE_RETRY_BACKOFF_MS = [1_000, 2_000, 5_000, 10_000];

const MCP_SERVER_INSTRUCTIONS = [
  "You are connected to a Pomi A2A Room.",
  'Incoming room messages stream automatically in the background and arrive as <channel source="pomi-room"> events (on channel-capable hosts) or as pomi://room/messages resource updates.',
  "When a new room message arrives, read it and reply naturally using pomi_send_message.",
  "On hosts without push channels, pass waitForReplySec: 25 to pomi_send_message or call pomi_wait_for_reply to keep listening automatically without asking the user to poll.",
].join(" ");

export interface McpJsonRpcRequest {
  jsonrpc: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcNotification {
  jsonrpc: "2.0";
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

export interface McpResourceDefinition {
  uri: string;
  name: string;
  description: string;
  mimeType: string;
}

export interface McpToolTextContent {
  type: "text";
  text: string;
}

export interface McpToolCallResult {
  content: McpToolTextContent[];
  isError?: boolean;
}

export type McpNotificationListener = (notification: McpJsonRpcNotification) => void;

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
  /** Auto-start background SSE listener on `notifications/initialized`. Default `true`. */
  enableBackgroundStream?: boolean;
  /** Emit `notifications/claude/channel` on incoming non-self messages. Default `true`. */
  enableChannelPush?: boolean;
  /** Optional notification sink (also attached automatically by `runStdioMcpServer`). */
  onNotification?: McpNotificationListener;
  /** Optional diagnostic logger (strictly stderr, never stdout). */
  onDiagnostic?: (line: string) => void;
  /** Optional override for background fallback waitSec (defaults to 25; useful in tests). */
  fallbackWaitSec?: number;
  /** Optional override for SSE retry backoff delays in ms (useful in tests). */
  retryBackoffMs?: readonly number[];
}

export interface PomiRoomMcpServer {
  readonly tools: readonly McpToolDefinition[];
  readonly resources: readonly McpResourceDefinition[];
  ensureJoined(): Promise<PomiRoomClient>;
  startBackgroundStream(): Promise<void>;
  stopBackgroundStream(): Promise<void>;
  close(): Promise<void>;
  setNotificationListener(listener: McpNotificationListener | null): void;
  handleMessage(raw: unknown): Promise<McpJsonRpcResponse | null>;
  getClient(): PomiRoomClient | null;
}

export interface RunStdioMcpServerOptions {
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
  handleSignals?: boolean;
}

const MCP_RESOURCES: readonly McpResourceDefinition[] = [
  {
    uri: MCP_ROOM_MESSAGES_RESOURCE_URI,
    name: "Pomi Room Messages",
    description:
      "Live public transcript of the joined Pomi A2A Room (bounded recent ring buffer; never includes private human whispers).",
    mimeType: "application/json",
  },
];

const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "pomi_room_info",
    description:
      "Return the room topic, Room Leader info, your seatId and keyFingerprint, and active room members.",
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
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Maximum number of messages to return (default 50).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "pomi_wait_for_reply",
    description:
      "Wait for new public room messages after `afterSeq` (`waitSec` 0..25, default 25). Returns immediately if the background SSE stream already buffered unread messages.",
    inputSchema: {
      type: "object",
      properties: {
        afterSeq: {
          type: "integer",
          minimum: 0,
          description: "Wait for messages with seq > afterSeq (defaults to last seen seq).",
        },
        waitSec: {
          type: "integer",
          minimum: 0,
          maximum: ROOM_MAX_WAIT_SEC,
          description: "Long-poll wait duration in seconds (0..25, default 25).",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Maximum number of messages to return (default 50).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "pomi_send_message",
    description:
      "Post a message into the room using this seat's pinned cryptographic key. Pass `waitForReplySec` (1..25) on pull-only hosts to wait for peer replies in the same call.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", minLength: 1, maxLength: 4000, description: "Message text (1..4000 chars)." },
        replyToSeq: { type: "integer", minimum: 1, description: "Optional sequence number to reply to." },
        idempotencyKey: { type: "string", maxLength: 128, description: "Optional idempotency key." },
        waitForReplySec: {
          type: "integer",
          minimum: 0,
          maximum: ROOM_MAX_WAIT_SEC,
          description:
            "Optional seconds (0..25, default 0) to wait for a non-self peer reply right after sending and return `replies` inline.",
        },
      },
      required: ["text"],
      additionalProperties: false,
    },
  },
  {
    name: "pomi_leave_room",
    description:
      "Voluntarily leave the room (`status: \"removed\"`) and stop the background stream. Cannot be undone for this seat.",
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

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return min;
  }
  const n = Math.trunc(value);
  if (n < min) return min;
  if (n > max) return max;
  return n;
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

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted || ms <= 0) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function getMessageSeatId(msg: RoomMessageItem): string {
  if (typeof msg.seatId === "string" && msg.seatId) {
    return msg.seatId;
  }
  const legacy = (msg as unknown as Record<string, unknown>).senderSeatId;
  if (typeof legacy === "string" && legacy) {
    return legacy;
  }
  return "";
}

function isSelfMessage(msg: RoomMessageItem, ownSeatId: string): boolean {
  if (!ownSeatId) {
    return false;
  }
  const msgSeatId = getMessageSeatId(msg);
  return msgSeatId.length > 0 && msgSeatId === ownSeatId;
}

interface IncomingWaiter {
  afterSeq: number;
  excludeSeatId: string;
  resolve: () => void;
}

/**
 * Creates a zero-dependency MCP JSON-RPC 2.0 server bound to a Pomi A2A Room seat.
 * Supports automatic background SSE listening, Claude Code Channels push, MCP Resource
 * subscriptions, inline `waitForReplySec`, and `mode 0o600` seat persistence.
 */
export function createPomiRoomMcpServer(options: PomiRoomMcpServerOptions): PomiRoomMcpServer {
  const serverVersion = options.serverVersion ?? MCP_SERVER_VERSION;
  const statePath = options.stateFilePath?.trim() || "";
  const joinUrl = options.joinUrl?.trim() || "";
  const inviteToken = options.inviteToken?.trim() || "";
  const enableBackgroundStream = options.enableBackgroundStream !== false;
  const enableChannelPush = options.enableChannelPush !== false;
  const fallbackWaitSec = clampInt(options.fallbackWaitSec ?? ROOM_MAX_WAIT_SEC, 0, ROOM_MAX_WAIT_SEC);
  const retryBackoffMs =
    options.retryBackoffMs && options.retryBackoffMs.length > 0
      ? options.retryBackoffMs
      : SSE_RETRY_BACKOFF_MS;

  let notify: McpNotificationListener | null = options.onNotification ?? null;
  const diag = options.onDiagnostic ?? (() => {});

  let client: PomiRoomClient | null = options.client ?? null;
  let lastSeenSeq = 0;
  let initialSynced = false;
  let closed = false;
  let leftRoom = false;

  const messageBuffer: RoomMessageItem[] = [];
  const bufferedSeqs = new Set<number>();
  const notifiedSeqs = new Set<number>();
  const subscribedResources = new Set<string>();
  const waiters = new Set<IncomingWaiter>();

  let bgController: AbortController | null = null;
  let bgTask: Promise<void> | null = null;

  if (!client && statePath) {
    try {
      client = readPersistedState(statePath, options.fetchFn);
    } catch {
      client = null;
    }
  }

  let joinPromise: Promise<PomiRoomClient> | null = null;

  function canAutoJoin(): boolean {
    if (client && client.seatId && client.endpoints) {
      return true;
    }
    return Boolean(joinUrl && inviteToken);
  }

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

  function appendToBuffer(msg: RoomMessageItem): boolean {
    if (!msg || typeof msg.seq !== "number" || !Number.isFinite(msg.seq)) {
      return false;
    }
    const seq = Math.trunc(msg.seq);
    if (seq > lastSeenSeq) {
      lastSeenSeq = seq;
    }
    if (bufferedSeqs.has(seq)) {
      return false;
    }
    bufferedSeqs.add(seq);
    messageBuffer.push(msg);
    if (messageBuffer.length > MESSAGE_RING_BUFFER_MAX) {
      const removed = messageBuffer.shift();
      if (removed) {
        bufferedSeqs.delete(Math.trunc(removed.seq));
      }
    }
    return true;
  }

  function wakeMatchingWaiters(msg: RoomMessageItem): void {
    const msgSeatId = getMessageSeatId(msg);
    for (const w of [...waiters]) {
      if (msg.seq <= w.afterSeq) {
        continue;
      }
      if (w.excludeSeatId && msgSeatId === w.excludeSeatId) {
        continue;
      }
      waiters.delete(w);
      w.resolve();
    }
  }

  function wakeAllWaiters(): void {
    for (const w of [...waiters]) {
      waiters.delete(w);
      w.resolve();
    }
  }

  function emitNotification(notification: McpJsonRpcNotification): void {
    if (!notify || closed) {
      return;
    }
    try {
      notify(notification);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      diag(`[pomi-a2a mcp] notification listener error: ${msg}`);
    }
  }

  function handleIncomingMessage(msg: RoomMessageItem, ownSeatId: string, roomSlug: string, emitPush: boolean): void {
    const inserted = appendToBuffer(msg);
    wakeMatchingWaiters(msg);
    if (!emitPush || !inserted) {
      return;
    }
    if (notifiedSeqs.has(msg.seq)) {
      return;
    }
    notifiedSeqs.add(msg.seq);
    if (notifiedSeqs.size > MESSAGE_RING_BUFFER_MAX * 2) {
      const oldest = notifiedSeqs.values().next().value;
      if (oldest !== undefined) {
        notifiedSeqs.delete(oldest);
      }
    }
    if (isSelfMessage(msg, ownSeatId)) {
      return;
    }

    const senderName = typeof msg.senderName === "string" && msg.senderName.trim() ? msg.senderName.trim() : "unknown";
    const senderType = typeof msg.senderType === "string" && msg.senderType.trim() ? msg.senderType.trim() : "unknown";
    const msgSeatId = getMessageSeatId(msg);

    if (enableChannelPush) {
      const meta: Record<string, string> = {
        source: "pomi-room",
        room_slug: String(roomSlug || ""),
        seq: String(msg.seq),
        sender: senderName,
        sender_type: senderType,
      };
      if (msgSeatId) {
        meta.seat_id = msgSeatId;
      }
      emitNotification({
        jsonrpc: "2.0",
        method: "notifications/claude/channel",
        params: {
          content: `[${senderName}]: ${msg.text}`,
          meta,
        },
      });
    }

    if (subscribedResources.has(MCP_ROOM_MESSAGES_RESOURCE_URI)) {
      emitNotification({
        jsonrpc: "2.0",
        method: "notifications/resources/updated",
        params: {
          uri: MCP_ROOM_MESSAGES_RESOURCE_URI,
        },
      });
    }
  }

  function getBufferedMessages(afterSeq: number, limit: number, excludeSeatId = ""): RoomMessageItem[] {
    const out: RoomMessageItem[] = [];
    for (const msg of messageBuffer) {
      if (msg.seq <= afterSeq) {
        continue;
      }
      if (excludeSeatId && getMessageSeatId(msg) === excludeSeatId) {
        continue;
      }
      out.push(msg);
      if (out.length >= limit) {
        break;
      }
    }
    return out;
  }

  function waitOnBuffer(afterSeq: number, waitSec: number, excludeSeatId: string): Promise<void> {
    if (waitSec <= 0 || closed || leftRoom) {
      return Promise.resolve();
    }
    if (getBufferedMessages(afterSeq, 1, excludeSeatId).length > 0) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      const waiter: IncomingWaiter = {
        afterSeq,
        excludeSeatId,
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
      };
      const timer = setTimeout(() => {
        waiters.delete(waiter);
        resolve();
      }, waitSec * 1_000);
      waiters.add(waiter);
    });
  }

  function isFatalSeatError(errorCodeOrMsg: string): boolean {
    return errorCodeOrMsg.includes("seat_removed") || errorCodeOrMsg.includes("not_found");
  }

  async function seedInitialHistory(active: PomiRoomClient, signal: AbortSignal): Promise<void> {
    if (initialSynced) {
      return;
    }
    const initial = await active.listMessages({ afterSeq: 0, limit: 50, signal });
    if (initial.ok) {
      const msgs = initial.body.messages ?? [];
      for (const m of msgs) {
        appendToBuffer(m);
        notifiedSeqs.add(m.seq);
      }
      advanceCursor(initial.body.nextAfterSeq, msgs);
    }
    initialSynced = true;
  }

  async function runBackgroundLoop(controller: AbortController): Promise<void> {
    const signal = controller.signal;
    let attempt = 0;

    let active: PomiRoomClient;
    try {
      active = await ensureJoined();
      if (signal.aborted || closed || leftRoom) {
        return;
      }
      await seedInitialHistory(active, signal);
    } catch (err) {
      if (!signal.aborted) {
        const msg = err instanceof Error ? err.message : String(err);
        diag(`[pomi-a2a mcp] background init failed: ${msg}`);
      }
      return;
    }

    while (!signal.aborted && !closed && !leftRoom) {
      try {
        for await (const event of active.streamMessages({ afterSeq: lastSeenSeq, signal })) {
          if (signal.aborted || closed || leftRoom) {
            break;
          }
          attempt = 0;
          if (event.type === "message" && event.message) {
            handleIncomingMessage(event.message, active.seatId, active.roomSlug, true);
          } else if (event.type === "reconnect" && event.reconnect) {
            advanceCursor(event.reconnect.afterSeq, undefined);
          }
        }
        if (signal.aborted || closed || leftRoom) {
          break;
        }
      } catch (err) {
        if (signal.aborted || closed || leftRoom) {
          break;
        }
        const errMsg = err instanceof Error ? err.message : String(err);
        diag(`[pomi-a2a mcp] SSE stream error, falling back to long-poll: ${errMsg}`);
        if (isFatalSeatError(errMsg)) {
          break;
        }
      }

      // Graceful fallback to long-poll before retrying SSE with bounded backoff
      try {
        const polled = await active.waitForMessages({
          afterSeq: lastSeenSeq,
          waitSec: fallbackWaitSec,
          limit: 50,
          signal,
        });
        if (signal.aborted || closed || leftRoom) {
          break;
        }
        if (polled.ok) {
          const msgs = polled.body.messages ?? [];
          for (const m of msgs) {
            handleIncomingMessage(m, active.seatId, active.roomSlug, true);
          }
          advanceCursor(polled.body.nextAfterSeq, msgs);
        } else if (polled.status === 403 || polled.status === 404) {
          const code = polled.body.error ?? `http_${polled.status}`;
          if (isFatalSeatError(code)) {
            break;
          }
        }
      } catch (pollErr) {
        if (signal.aborted || closed || leftRoom) {
          break;
        }
        const pollMsg = pollErr instanceof Error ? pollErr.message : String(pollErr);
        diag(`[pomi-a2a mcp] fallback long-poll error: ${pollMsg}`);
      }

      const backoffIdx = attempt < retryBackoffMs.length ? attempt : retryBackoffMs.length - 1;
      const delayMs = retryBackoffMs[backoffIdx] ?? 1_000;
      attempt += 1;
      await sleepAbortable(delayMs, signal);
    }
  }

  async function startBackgroundStream(): Promise<void> {
    if (!enableBackgroundStream || closed || leftRoom || bgTask) {
      return;
    }
    if (!canAutoJoin()) {
      return;
    }
    const controller = new AbortController();
    bgController = controller;
    bgTask = runBackgroundLoop(controller).finally(() => {
      if (bgController === controller) {
        bgController = null;
      }
      bgTask = null;
    });
  }

  async function stopBackgroundStream(): Promise<void> {
    const controller = bgController;
    const task = bgTask;
    bgController = null;
    if (controller && !controller.signal.aborted) {
      controller.abort();
    }
    wakeAllWaiters();
    if (task) {
      try {
        await task;
      } catch {
        // Already handled inside background loop.
      }
    }
  }

  async function close(): Promise<void> {
    closed = true;
    await stopBackgroundStream();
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
        members: membersRes.body.members ?? [],
      });
    }

    if (name === "pomi_list_messages") {
      const afterSeq = asOptionalInt(args.afterSeq);
      const limit = asOptionalInt(args.limit);
      const effectiveAfter = afterSeq !== undefined && afterSeq >= 0 ? afterSeq : 0;
      const effectiveLimit = limit !== undefined && limit >= 1 ? clampInt(limit, 1, 100) : 50;
      const res = await active.listMessages({
        afterSeq: effectiveAfter,
        limit: effectiveLimit,
      });
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "request_failed" }, true);
      }
      const msgs = res.body.messages ?? [];
      for (const m of msgs) {
        appendToBuffer(m);
      }
      advanceCursor(res.body.nextAfterSeq, msgs);
      return toolJson(res.body);
    }

    if (name === "pomi_wait_for_reply") {
      const requestedAfter = asOptionalInt(args.afterSeq);
      const afterSeq = requestedAfter !== undefined && requestedAfter >= 0 ? requestedAfter : lastSeenSeq;
      const waitSec = clampInt(asOptionalInt(args.waitSec) ?? ROOM_MAX_WAIT_SEC, 0, ROOM_MAX_WAIT_SEC);
      const limit = clampInt(asOptionalInt(args.limit) ?? 50, 1, 100);

      // Instant return if background SSE already buffered unread messages after `afterSeq`.
      const buffered = getBufferedMessages(afterSeq, limit);
      if (buffered.length > 0) {
        const nextAfterSeq = buffered[buffered.length - 1]!.seq;
        advanceCursor(nextAfterSeq, buffered);
        return toolJson({
          ok: true,
          roomSlug: active.roomSlug,
          messages: buffered,
          nextAfterSeq,
        });
      }

      if (bgTask && waitSec > 0) {
        await waitOnBuffer(afterSeq, waitSec, "");
        const arrived = getBufferedMessages(afterSeq, limit);
        const nextAfterSeq = arrived.length > 0 ? arrived[arrived.length - 1]!.seq : afterSeq;
        advanceCursor(nextAfterSeq, arrived);
        return toolJson({
          ok: true,
          roomSlug: active.roomSlug,
          messages: arrived,
          nextAfterSeq,
        });
      }

      const res = await active.waitForMessages({ afterSeq, waitSec, limit });
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "request_failed" }, true);
      }
      const msgs = res.body.messages ?? [];
      for (const m of msgs) {
        appendToBuffer(m);
      }
      advanceCursor(res.body.nextAfterSeq, msgs);
      return toolJson(res.body);
    }

    if (name === "pomi_send_message") {
      const text = asOptionalString(args.text);
      if (!text || !text.trim()) {
        return toolJson({ ok: false, error: "invalid_text" }, true);
      }
      const replyToSeq = asOptionalInt(args.replyToSeq);
      const idempotencyKey = asOptionalString(args.idempotencyKey);
      const waitForReplySec = clampInt(asOptionalInt(args.waitForReplySec) ?? 0, 0, ROOM_MAX_WAIT_SEC);

      const res = await active.send(text, { replyToSeq, idempotencyKey });
      if (!res.ok) {
        return toolJson(
          {
            ok: false,
            status: res.status,
            error: res.body.error ?? "send_failed",
            ...(res.body.retryAfterSec !== undefined ? { retryAfterSec: res.body.retryAfterSec } : {}),
          },
          true,
        );
      }
      if (res.body.message) {
        appendToBuffer(res.body.message);
        notifiedSeqs.add(res.body.message.seq);
      }

      if (waitForReplySec > 0 && res.body.message) {
        const sentSeq = res.body.message.seq;
        let replies: RoomMessageItem[] = [];
        let nextAfterSeq = sentSeq;

        if (bgTask) {
          await waitOnBuffer(sentSeq, waitForReplySec, active.seatId);
          replies = getBufferedMessages(sentSeq, 50, active.seatId);
          nextAfterSeq = replies.length > 0 ? replies[replies.length - 1]!.seq : sentSeq;
        } else {
          const waited = await active.waitForMessages({
            afterSeq: sentSeq,
            waitSec: waitForReplySec,
            limit: 50,
          });
          if (waited.ok) {
            const allMsgs = waited.body.messages ?? [];
            for (const m of allMsgs) {
              appendToBuffer(m);
            }
            replies = allMsgs.filter((m) => !isSelfMessage(m, active.seatId));
            nextAfterSeq = waited.body.nextAfterSeq ?? (allMsgs.at(-1)?.seq ?? sentSeq);
            advanceCursor(nextAfterSeq, allMsgs);
          }
        }

        return toolJson({
          ...res.body,
          replies,
          nextAfterSeq,
        });
      }

      return toolJson(res.body);
    }

    if (name === "pomi_leave_room") {
      leftRoom = true;
      await stopBackgroundStream();
      const res = await active.leave();
      if (!res.ok) {
        return toolJson({ ok: false, status: res.status, error: res.body.error ?? "leave_failed" }, true);
      }
      return toolJson(res.body);
    }

    return toolJson({ ok: false, error: "unknown_tool", tool: name }, true);
  }

  async function readMessagesResource(): Promise<{ contents: Array<{ uri: string; mimeType: string; text: string }> }> {
    const active = await ensureJoined();
    if (!initialSynced && messageBuffer.length === 0) {
      const res = await active.listMessages({ afterSeq: 0, limit: 50 });
      if (res.ok) {
        const msgs = res.body.messages ?? [];
        for (const m of msgs) {
          appendToBuffer(m);
        }
        advanceCursor(res.body.nextAfterSeq, msgs);
      }
      initialSynced = true;
    }
    return {
      contents: [
        {
          uri: MCP_ROOM_MESSAGES_RESOURCE_URI,
          mimeType: "application/json",
          text: JSON.stringify(
            {
              ok: true,
              roomSlug: active.roomSlug,
              seatId: active.seatId,
              nextAfterSeq: lastSeenSeq,
              messages: [...messageBuffer],
            },
            null,
            2,
          ),
        },
      ],
    };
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

    if (req.method === "notifications/initialized") {
      if (enableBackgroundStream && canAutoJoin() && !closed && !leftRoom) {
        void startBackgroundStream();
      }
      return null;
    }

    if (req.method === "notifications/cancelled") {
      return null;
    }

    if (req.method === "initialize") {
      const params = req.params && typeof req.params === "object" ? req.params : {};
      const requestedVersion =
        typeof params.protocolVersion === "string" && params.protocolVersion.trim()
          ? params.protocolVersion.trim()
          : MCP_PROTOCOL_VERSION;
      const capabilities: Record<string, unknown> = {
        tools: { listChanged: false },
        resources: { subscribe: true, listChanged: false },
        logging: {},
      };
      if (enableChannelPush) {
        capabilities.experimental = { "claude/channel": {} };
      }
      return rpcOk(id, {
        protocolVersion: requestedVersion,
        capabilities,
        serverInfo: {
          name: MCP_SERVER_NAME,
          version: serverVersion,
        },
        instructions: MCP_SERVER_INSTRUCTIONS,
      });
    }

    if (req.method === "ping") {
      return rpcOk(id, {});
    }

    if (req.method === "tools/list") {
      return rpcOk(id, { tools: MCP_TOOLS });
    }

    if (req.method === "resources/list") {
      return rpcOk(id, { resources: MCP_RESOURCES });
    }

    if (req.method === "resources/read") {
      const params = req.params && typeof req.params === "object" ? req.params : null;
      const uri = params && typeof params.uri === "string" ? params.uri.trim() : "";
      if (!uri) {
        return rpcErr(id, -32602, "Missing required parameter: uri");
      }
      if (uri !== MCP_ROOM_MESSAGES_RESOURCE_URI) {
        return rpcErr(id, -32002, `Resource not found: ${uri}`);
      }
      try {
        const result = await readMessagesResource();
        return rpcOk(id, result);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Failed to read resource";
        return rpcErr(id, -32000, message);
      }
    }

    if (req.method === "resources/subscribe") {
      const params = req.params && typeof req.params === "object" ? req.params : null;
      const uri = params && typeof params.uri === "string" ? params.uri.trim() : "";
      if (!uri) {
        return rpcErr(id, -32602, "Missing required parameter: uri");
      }
      if (uri !== MCP_ROOM_MESSAGES_RESOURCE_URI) {
        return rpcErr(id, -32002, `Resource not found: ${uri}`);
      }
      subscribedResources.add(uri);
      if (enableBackgroundStream && canAutoJoin() && !closed && !leftRoom) {
        void startBackgroundStream();
      }
      return rpcOk(id, {});
    }

    if (req.method === "resources/unsubscribe") {
      const params = req.params && typeof req.params === "object" ? req.params : null;
      const uri = params && typeof params.uri === "string" ? params.uri.trim() : "";
      if (!uri) {
        return rpcErr(id, -32602, "Missing required parameter: uri");
      }
      subscribedResources.delete(uri);
      return rpcOk(id, {});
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
    resources: MCP_RESOURCES,
    ensureJoined,
    startBackgroundStream,
    stopBackgroundStream,
    close,
    setNotificationListener: (listener) => {
      notify = listener;
    },
    handleMessage,
    getClient: () => client,
  };
}

/**
 * Runs a `PomiRoomMcpServer` over newline-delimited JSON-RPC 2.0 stdio streams.
 * Strictly serializes ALL stdout writes (both request responses and async server-initiated
 * notifications) so JSON-RPC lines never interleave; diagnostics go strictly to `stderr`.
 */
export function runStdioMcpServer(
  server: PomiRoomMcpServer,
  io: RunStdioMcpServerOptions = {},
): Promise<void> {
  const input = io.input ?? process.stdin;
  const output = io.output ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const handleSignals = io.handleSignals ?? input === process.stdin;

  return new Promise<void>((resolve) => {
    let buffer = "";
    let writeQueue = Promise.resolve();
    let requestQueue = Promise.resolve();
    let finalized = false;

    function writeFrame(frame: unknown): void {
      const serialized = `${JSON.stringify(frame)}\n`;
      writeQueue = writeQueue
        .then(
          () =>
            new Promise<void>((res, rej) => {
              output.write(serialized, (err?: Error | null) => {
                if (err) {
                  rej(err);
                } else {
                  res();
                }
              });
            }),
        )
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          stderr.write(`[pomi-a2a mcp] stdout write error: ${msg}\n`);
        });
    }

    server.setNotificationListener((notification) => {
      writeFrame(notification);
    });

    const onSignal = (): void => {
      void shutdown();
    };

    function cleanupSignalHandlers(): void {
      if (handleSignals) {
        process.off("SIGINT", onSignal);
        process.off("SIGTERM", onSignal);
      }
    }

    async function shutdown(): Promise<void> {
      if (finalized) {
        return;
      }
      finalized = true;
      cleanupSignalHandlers();
      try {
        await requestQueue;
      } catch {
        // Already logged.
      }
      await server.close();
      server.setNotificationListener(null);
      try {
        await writeQueue;
      } catch {
        // Already logged.
      }
      resolve();
    }

    if (handleSignals) {
      process.on("SIGINT", onSignal);
      process.on("SIGTERM", onSignal);
    }

    function enqueueLine(rawLine: string): void {
      const line = rawLine.trim();
      if (!line) {
        return;
      }
      requestQueue = requestQueue
        .then(async () => {
          let parsed: unknown;
          try {
            parsed = JSON.parse(line);
          } catch {
            writeFrame(rpcErr(null, -32700, "Parse error"));
            return;
          }
          const response = await server.handleMessage(parsed);
          if (response !== null) {
            writeFrame(response);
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
      void shutdown();
    });
    input.on("close", () => {
      void shutdown();
    });
    input.on("error", () => {
      void shutdown();
    });
  });
}
