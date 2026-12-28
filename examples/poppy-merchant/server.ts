/**
 * Reference Poppy 1.0 merchant server using only Node.js built-in modules.
 *
 * Implements:
 *   GET  /.well-known/poppy.json
 *   POST /poppy/conversations
 *   POST /poppy/conversations/:id/messages
 *   GET  /poppy/conversations/:id/events?cursor=&wait=
 *
 * Run standalone:
 *   PORT=8787 PUBLIC_ORIGIN=https://merchant.example node examples/poppy-merchant/server.ts
 */
import http from "node:http";
import { pathToFileURL } from "node:url";
import {
  POMI_POPPY_CLIENT_ID,
  ReplayCache,
  buildPoppyDiscovery,
  createOperatorJwksResolver,
  randomId,
  verifyPoppyRequest,
  type OperatorKeyResolver,
  type PoppyEvent,
  type PoppyEventsResponse,
  type PoppyHandoffState,
  type PoppyResponder,
} from "../../src/index.ts";

export interface MerchantServerOptions {
  organizationName: string;
  /** Public origin hosting this merchant (for example, `https://merchant.example`). */
  origin: string;
  /** Optional custom operator key resolver (defaults to live HTTP JWKS resolution). */
  resolveOperatorKey?: OperatorKeyResolver;
  /** Optional allowlist of operator `client_id` issuers (defaults to Pomi production). */
  allowedIssuers?: readonly string[];
  /** Custom reply generator for merchant responses. */
  generateReply?: (input: {
    text: string;
    locale?: string;
    subject: string;
  }) => { text: string; handoffToHuman?: boolean; humanName?: string };
}

interface StoredConversation {
  id: string;
  subject: string;
  events: PoppyEvent[];
  seenRequests: Map<string, string>;
  responder: PoppyResponder;
  handoff: PoppyHandoffState;
  closed: boolean;
}

const MAX_BODY_BYTES = 32_768;

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(payload);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown> | null> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buf.length;
    if (bytes > MAX_BODY_BYTES) return null;
    chunks.push(buf);
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function defaultReply(input: { text: string }): { text: string; handoffToHuman?: boolean; humanName?: string } {
  if (/human|staff|manager|person|사람|직원|担当/i.test(input.text)) {
    return {
      text: "Hi, this is Kenji at the front desk. I have your note and can confirm availability right away.",
      handoffToHuman: true,
      humanName: "Kenji",
    };
  }
  return {
    text: "Thanks for reaching out. We have open seats this Friday at 19:00 and 20:30 for four guests.",
  };
}

/** Creates an HTTP server implementing the Poppy 1.0 merchant wire contract. */
export function createPoppyMerchantServer(options: MerchantServerOptions): http.Server {
  const originUrl = new URL(options.origin);
  const origin = originUrl.origin;
  const endpoint = `${origin}/poppy/conversations`;
  const discovery = buildPoppyDiscovery({
    organizationName: options.organizationName,
    domain: originUrl.host,
    endpoint,
  });

  const resolveOperatorKey = options.resolveOperatorKey ?? createOperatorJwksResolver();
  const replay = new ReplayCache(10_000);
  const conversations = new Map<string, StoredConversation>();
  const generateReply = options.generateReply ?? defaultReply;

  function appendTurn(conv: StoredConversation, reqId: string, text: string, locale?: string): "ok" | "conflict" {
    const previous = conv.seenRequests.get(reqId);
    if (previous !== undefined) {
      return previous === text ? "ok" : "conflict";
    }
    conv.seenRequests.set(reqId, text);
    conv.events.push({
      id: `ev_${conv.events.length + 1}`,
      type: "message",
      message: {
        id: reqId,
        role: "user",
        author: { type: "agent" },
        text,
      },
    });

    const reply = generateReply({ text, locale, subject: conv.subject });
    if (reply.handoffToHuman) {
      conv.responder = "human";
      conv.handoff = "connected";
      conv.events.push({
        id: `ev_${conv.events.length + 1}`,
        type: "state",
        handoff: "connected",
        closed: false,
      });
    }
    conv.events.push({
      id: `ev_${conv.events.length + 1}`,
      type: "message",
      message: {
        role: "assistant",
        author: reply.handoffToHuman
          ? { type: "human", name: reply.humanName ?? "Staff" }
          : { type: "agent", name: options.organizationName },
        text: reply.text,
      },
    });
    return "ok";
  }

  return http.createServer(async (req, res) => {
    const method = (req.method ?? "GET").toUpperCase();
    const parsedUrl = new URL(req.url ?? "/", origin);

    if (method === "GET" && parsedUrl.pathname === "/.well-known/poppy.json") {
      res.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=300",
      });
      res.end(JSON.stringify(discovery));
      return;
    }

    if (method !== "GET" && method !== "POST") {
      sendJson(res, 405, { error: "invalid_request" });
      return;
    }

    const auth = await verifyPoppyRequest({
      headers: req.headers,
      method,
      url: parsedUrl.href,
      expectedAudience: origin,
      resolveOperatorKey,
      allowedIssuers: options.allowedIssuers,
      consumeJti: (key, expMs) => replay.consume(key, expMs),
    });

    if (!auth.ok) {
      const status = auth.code === "version_unsupported" ? 400 : 401;
      const error = auth.code === "version_unsupported" ? "version_unsupported" : "invalid_session";
      sendJson(res, status, { error, detail: auth.detail });
      return;
    }

    if (method === "POST" && parsedUrl.pathname === "/poppy/conversations") {
      const body = await readJsonBody(req);
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      const msg = body?.message && typeof body.message === "object" ? (body.message as Record<string, unknown>) : null;
      const text = typeof msg?.text === "string" ? msg.text.trim() : "";
      const ctx = msg?.context && typeof msg.context === "object" ? (msg.context as Record<string, unknown>) : null;
      const locale = typeof ctx?.locale === "string" ? ctx.locale : undefined;
      if (!id || !text) {
        sendJson(res, 400, { error: "invalid_request" });
        return;
      }
      const existing = [...conversations.values()].find(
        (c) => c.subject === auth.session.subject && c.seenRequests.has(id),
      );
      if (existing) {
        if (existing.seenRequests.get(id) !== text) {
          sendJson(res, 409, { error: "request_id_conflict" });
          return;
        }
        sendJson(res, 200, { conversation_id: existing.id });
        return;
      }

      const conv: StoredConversation = {
        id: `conv_${randomId(10)}`,
        subject: auth.session.subject,
        events: [],
        seenRequests: new Map(),
        responder: "agent",
        handoff: "none",
        closed: false,
      };
      appendTurn(conv, id, text, locale);
      conversations.set(conv.id, conv);
      sendJson(res, 200, { conversation_id: conv.id });
      return;
    }

    const msgMatch = /^\/poppy\/conversations\/([A-Za-z0-9_-]+)\/messages$/.exec(parsedUrl.pathname);
    if (method === "POST" && msgMatch) {
      const conv = conversations.get(msgMatch[1]!);
      if (!conv || conv.subject !== auth.session.subject) {
        sendJson(res, 404, { error: "conversation_not_found" });
        return;
      }
      if (conv.closed) {
        sendJson(res, 409, { error: "conversation_closed" });
        return;
      }
      const body = await readJsonBody(req);
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      const msg = body?.message && typeof body.message === "object" ? (body.message as Record<string, unknown>) : null;
      const text = typeof msg?.text === "string" ? msg.text.trim() : "";
      if (!id || !text) {
        sendJson(res, 400, { error: "invalid_request" });
        return;
      }
      const outcome = appendTurn(conv, id, text);
      if (outcome === "conflict") {
        sendJson(res, 409, { error: "request_id_conflict" });
        return;
      }
      sendJson(res, 200, { conversation_id: conv.id });
      return;
    }

    const evMatch = /^\/poppy\/conversations\/([A-Za-z0-9_-]+)\/events$/.exec(parsedUrl.pathname);
    if (method === "GET" && evMatch) {
      const conv = conversations.get(evMatch[1]!);
      if (!conv || conv.subject !== auth.session.subject) {
        sendJson(res, 404, { error: "conversation_not_found" });
        return;
      }
      const cursor = parsedUrl.searchParams.get("cursor");
      let startIndex = 0;
      if (cursor) {
        const idx = conv.events.findIndex((ev) => ev.id === cursor);
        if (idx < 0) {
          sendJson(res, 400, { error: "invalid_cursor" });
          return;
        }
        startIndex = idx + 1;
      }
      const slice = conv.events.slice(startIndex);
      const nextCursor = slice.at(-1)?.id ?? cursor ?? null;
      const payload: PoppyEventsResponse = {
        events: slice,
        cursor: nextCursor,
        has_more: false,
        working: false,
        responder: conv.responder,
        handoff: conv.handoff,
        closed: conv.closed,
      };
      sendJson(res, 200, payload);
      return;
    }

    sendJson(res, 404, { error: "invalid_request" });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 8787);
  const origin = process.env.PUBLIC_ORIGIN ?? `http://127.0.0.1:${port}`;
  const server = createPoppyMerchantServer({
    organizationName: process.env.MERCHANT_NAME ?? "Harbour Bistro",
    origin,
    allowedIssuers: [process.env.POPPY_CLIENT_ID ?? POMI_POPPY_CLIENT_ID],
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`Poppy 1.0 merchant listening at ${origin}`);
    console.log(`Discovery document: ${origin}/.well-known/poppy.json`);
  });
}
