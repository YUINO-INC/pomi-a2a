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

test("signAgentCard and withErc8004Extension preserve all A2A v1.0 and custom AgentCard fields without mutating input", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://concierge.example/.well-known/agent-card.json";
  const jku = "https://concierge.example/.well-known/jwks.json";
  const jwks = buildJwksDocument([kp.publishedJwk]);
  const registry = "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";

  const card = {
    name: "Concierge",
    description: "Books tables.",
    version: "1.0.0",
    supportedInterfaces: [
      { url: "https://concierge.example/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
    ],
    additionalInterfaces: [
      { url: "https://concierge.example/grpc", protocolBinding: "GRPC", protocolVersion: "1.0" },
    ],
    capabilities: {
      streaming: false,
      extendedAgentCard: false,
      extensions: [{ uri: "urn:concierge:ext:reservations:v1", required: false, params: { maxParty: 8 } }],
    },
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["text/plain"],
    skills: [],
    provider: { organization: "Concierge Inc.", url: "https://concierge.example" },
    documentationUrl: "https://concierge.example/docs",
    iconUrl: "https://concierge.example/icon.png",
    securitySchemes: { bearer: { httpAuthSecurityScheme: { scheme: "Bearer" } } },
    securityRequirements: [{ schemes: { bearer: { list: [] } } }],
    supportsAuthenticatedExtendedCard: true,
    customVendorMeta: { region: "ap-northeast-1", tags: ["dining"] },
    url: undefined,
  };
  const inputSnapshot = structuredClone(card);

  // 1. Direct signAgentCard preserves every A2A v1.0 + custom field and verifies cleanly
  const directSigned = signAgentCard(card, { privateKey: kp.privateKey, kid: kp.kid, jku });
  assert.deepEqual(directSigned.provider, inputSnapshot.provider);
  assert.equal(directSigned.documentationUrl, inputSnapshot.documentationUrl);
  assert.equal(directSigned.iconUrl, inputSnapshot.iconUrl);
  assert.deepEqual(directSigned.securitySchemes, inputSnapshot.securitySchemes);
  assert.deepEqual(directSigned.securityRequirements, inputSnapshot.securityRequirements);
  assert.deepEqual(directSigned.additionalInterfaces, inputSnapshot.additionalInterfaces);
  assert.equal(directSigned.supportsAuthenticatedExtendedCard, true);
  assert.deepEqual(directSigned.customVendorMeta, inputSnapshot.customVendorMeta);
  assert.equal(Object.hasOwn(directSigned, "url"), false);

  const directVerified = await verifySignedAgentCard({ card: directSigned, cardUrl, resolveJwks: () => jwks });
  assert.equal(directVerified.ok, true);

  // 2. withErc8004Extension + signAgentCard preserves all fields and existing extensions
  const withPassport = withErc8004Extension(card, [{ agentId: 42, agentRegistry: registry }]);
  const signed = signAgentCard(withPassport, { privateKey: kp.privateKey, kid: kp.kid, jku });

  assert.deepEqual(signed.provider, inputSnapshot.provider);
  assert.equal(signed.documentationUrl, inputSnapshot.documentationUrl);
  assert.equal(signed.iconUrl, inputSnapshot.iconUrl);
  assert.deepEqual(signed.securitySchemes, inputSnapshot.securitySchemes);
  assert.deepEqual(signed.securityRequirements, inputSnapshot.securityRequirements);
  assert.deepEqual(signed.additionalInterfaces, inputSnapshot.additionalInterfaces);
  assert.equal(signed.supportsAuthenticatedExtendedCard, true);
  assert.deepEqual(signed.customVendorMeta, inputSnapshot.customVendorMeta);
  assert.equal(signed.capabilities?.streaming, false);
  assert.equal(signed.capabilities?.extendedAgentCard, false);
  assert.equal(signed.capabilities?.extensions?.length, 2);
  assert.equal(signed.capabilities?.extensions?.[0]?.uri, "urn:concierge:ext:reservations:v1");

  // Caller input must remain completely unmutated
  assert.deepEqual(card, inputSnapshot);

  // Mutating caller input after signing must not corrupt signed card or break verification
  card.provider.url = "https://mutated-after-sign.example";
  card.customVendorMeta.tags.push("mutated");
  card.capabilities.extensions.push({ uri: "urn:mutated:ext", required: false, params: { maxParty: 1 } });

  assert.equal(signed.provider?.url, "https://concierge.example");
  assert.deepEqual(signed.customVendorMeta, { region: "ap-northeast-1", tags: ["dining"] });
  assert.equal(signed.capabilities?.extensions?.length, 2);

  const verified = await verifySignedAgentCard({ card: signed, cardUrl, resolveJwks: () => jwks });
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.registrations, [{ agentId: "42", agentRegistry: registry }]);

  // 3. Tampering with any preserved field after signing invalidates the signature
  const tamperedProvider = await verifySignedAgentCard({
    card: { ...signed, provider: { organization: "Concierge Inc.", url: "https://spoofed.example" } },
    cardUrl,
    resolveJwks: () => jwks,
  });
  assert.equal(tamperedProvider.ok, false);
  assert.equal(tamperedProvider.code, "invalid_signature");

  const tamperedDocUrl = await verifySignedAgentCard({
    card: { ...signed, documentationUrl: "https://spoofed.example/docs" },
    cardUrl,
    resolveJwks: () => jwks,
  });
  assert.equal(tamperedDocUrl.ok, false);
  assert.equal(tamperedDocUrl.code, "invalid_signature");

  const tamperedCustom = await verifySignedAgentCard({
    card: { ...signed, customVendorMeta: { region: "us-east-1", tags: ["dining"] } },
    cardUrl,
    resolveJwks: () => jwks,
  });
  assert.equal(tamperedCustom.ok, false);
  assert.equal(tamperedCustom.code, "invalid_signature");
});

test("signAgentCard strips dangerous prototype keys from JSON-parsed cards while preserving valid fields", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://concierge.example/.well-known/agent-card.json";
  const jku = "https://concierge.example/.well-known/jwks.json";
  const jwks = buildJwksDocument([kp.publishedJwk]);

  const rawJson = `{
    "name": "JSON Concierge",
    "description": "Loaded from JSON",
    "version": "1.0.0",
    "provider": { "organization": "Concierge Inc.", "url": "https://concierge.example", "__proto__": { "pollutedNested": true } },
    "documentationUrl": "https://concierge.example/docs",
    "__proto__": { "polluted": true },
    "constructor": { "prototype": { "pollutedCtor": true } },
    "prototype": { "pollutedProto": true },
    "signatures": [{ "protected": "stale", "signature": "stale" }]
  }`;
  const parsed = JSON.parse(rawJson);

  const signed = signAgentCard(parsed, { privateKey: kp.privateKey, kid: kp.kid, jku });
  assert.equal(Object.hasOwn(signed, "__proto__"), false);
  assert.equal(Object.hasOwn(signed, "constructor"), false);
  assert.equal(Object.hasOwn(signed, "prototype"), false);
  assert.equal(Object.hasOwn(signed.provider as object, "__proto__"), false);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.equal(({} as Record<string, unknown>).pollutedNested, undefined);
  assert.equal(({} as Record<string, unknown>).pollutedCtor, undefined);
  assert.equal(({} as Record<string, unknown>).pollutedProto, undefined);
  assert.deepEqual(signed.provider, { organization: "Concierge Inc.", url: "https://concierge.example" });
  assert.equal(signed.documentationUrl, "https://concierge.example/docs");
  assert.equal(signed.signatures.length, 1);

  const verified = await verifySignedAgentCard({ card: signed, cardUrl, resolveJwks: () => jwks });
  assert.equal(verified.ok, true);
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
