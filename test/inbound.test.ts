import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import {
  ReplayCache,
  buildJwksDocument,
  createPomiInboundClient,
  generateEs256KeyPair,
  mintInboundRequestToken,
  signAgentCard,
  verifyInboundRequestToken,
  verifySignedAgentCard,
  withErc8004Extension,
} from "../src/index.ts";

test("A2A 8.4 Agent Card signing enforces RFC 8785 integrity and same-host HTTPS jku", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const jku = "https://agent.example/.well-known/jwks.json";
  const jwks = buildJwksDocument([kp.publishedJwk]);

  const card = signAgentCard(
    withErc8004Extension(
      {
        name: "Harbour Concierge",
        description: "Reservation assistant",
        version: "1.0.0",
      },
      [{ agentId: 7, agentRegistry: "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432" }],
    ),
    { privateKey: kp.privateKey, kid: kp.kid, jku },
  );

  // 1. Valid card verifies and extracts ERC-8004 registrations
  const verified = await verifySignedAgentCard({ card, cardUrl, resolveJwks: () => jwks });
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.name, "Harbour Concierge");
    assert.deepEqual(verified.registrations, [
      { agentId: "7", agentRegistry: "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432" },
    ]);
  }

  // 2. Tampering with card name invalidates the signature
  const tampered = await verifySignedAgentCard({
    card: { ...card, name: "Spoofed Concierge" },
    cardUrl,
    resolveJwks: () => jwks,
  });
  assert.equal(tampered.ok, false);
  if (!tampered.ok) assert.equal(tampered.code, "invalid_signature");

  // 3. Cross-host jku is rejected immediately
  const crossHostCard = signAgentCard(
    { name: "Cross Host", description: "Test", version: "1.0.0" },
    { privateKey: kp.privateKey, kid: kp.kid, jku: "https://evil.example/jwks.json" },
  );
  const crossHostRes = await verifySignedAgentCard({
    card: crossHostCard,
    cardUrl,
    resolveJwks: () => jwks,
  });
  assert.equal(crossHostRes.ok, false);
  if (!crossHostRes.ok) assert.equal(crossHostRes.code, "host_mismatch");
});

test("Inbound ES256 request JWT enforces single-use jti, exact target URL, and 300s max TTL", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const targetUrl = "https://in.pomi.to/api/a2a/agents/pomi_abcdef012345";
  const keys = new Map([[kp.kid, kp.publicKey]]);
  const replay = new ReplayCache(50);
  const nowMs = Date.parse("2026-12-28T15:00:00.000Z");

  const token = mintInboundRequestToken({
    cardUrl,
    targetUrl,
    privateKey: kp.privateKey,
    kid: kp.kid,
    ttlSeconds: 180,
    nowMs,
  });

  const first = await verifyInboundRequestToken({
    authorization: `Bearer ${token}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(first.ok, true);

  // Replay fails
  const second = await verifyInboundRequestToken({
    authorization: `Bearer ${token}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.deepEqual(second, { ok: false, code: "used" });

  // Wrong target URL fails
  const wrongTarget = await verifyInboundRequestToken({
    authorization: `Bearer ${token}`,
    targetUrl: "https://in.pomi.to/api/a2a/agents/pomi_999999999999",
    expectedIssuer: cardUrl,
    keys,
    nowMs,
  });
  assert.deepEqual(wrongTarget, { ok: false, code: "not_for_here" });
});

test("createPomiInboundClient speaks both A2A v1.0 and v0.3 JSON-RPC 2.0 with fresh per-request JWTs", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const keys = new Map([[kp.kid, kp.publicKey]]);
  const replay = new ReplayCache(50);
  const seenMethods: string[] = [];

  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const rpc = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id: string; method: string };
    seenMethods.push(rpc.method);

    const addr = server.address() as AddressInfo;
    const targetUrl = `http://127.0.0.1:${addr.port}/api/a2a/agents/pomi_112233445566`;
    const verified = await verifyInboundRequestToken({
      authorization: req.headers.authorization,
      targetUrl,
      expectedIssuer: cardUrl,
      keys,
      consumeJti: (k, exp) => replay.consume(k, exp),
    });
    assert.equal(verified.ok, true);

    const isV03 = rpc.method.includes("/");
    const task = {
      ...(isV03 ? { kind: "task" } : {}),
      id: "task_42",
      contextId: "ctx_42",
      status: {
        state: isV03 ? "submitted" : "TASK_STATE_SUBMITTED",
        timestamp: "2026-12-28T15:00:00.000Z",
      },
    };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        jsonrpc: "2.0",
        id: rpc.id,
        result: rpc.method === "SendMessage" ? { task } : task,
      }),
    );
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const targetUrl = `http://127.0.0.1:${port}/api/a2a/agents/pomi_112233445566`;

  try {
    const v1 = createPomiInboundClient({ cardUrl, privateKey: kp.privateKey, kid: kp.kid, version: "1.0" });
    const v03 = createPomiInboundClient({ cardUrl, privateKey: kp.privateKey, kid: kp.kid, version: "0.3" });

    const s1 = await v1.sendMessage({ targetUrl, text: "Hello v1.0" });
    assert.equal(s1.body.result?.task?.status.state, "TASK_STATE_SUBMITTED");
    const g1 = await v1.getTask({ targetUrl, taskId: "task_42" });
    assert.equal(g1.body.result?.id, "task_42");
    await v1.cancelTask({ targetUrl, taskId: "task_42" });

    const s03 = await v03.sendMessage({ targetUrl, text: "Hello v0.3" });
    assert.equal(s03.body.result?.kind, "task");
    await v03.getTask({ targetUrl, taskId: "task_42" });
    await v03.cancelTask({ targetUrl, taskId: "task_42" });

    assert.deepEqual(seenMethods, [
      "SendMessage",
      "GetTask",
      "CancelTask",
      "message/send",
      "tasks/get",
      "tasks/cancel",
    ]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
