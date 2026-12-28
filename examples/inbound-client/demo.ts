/**
 * Reference Inbound A2A v1.0 client example.
 *
 * Generates an ES256 key pair, signs an A2A 8.4 Agent Card with an ERC-8004 registration
 * extension, builds the matching on-chain tokenURI registration document, and runs either:
 *   1. A live signed SendMessage call if POMI_AGENT_URL is set, or
 *   2. A self-contained loopback verification handshake so you can run it offline.
 *
 * Run:
 *   node examples/inbound-client/demo.ts
 */
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  ReplayCache,
  buildJwksDocument,
  buildRegistrationDocument,
  createPomiInboundClient,
  generateEs256KeyPair,
  importPrivateEcJwk,
  signAgentCard,
  verifyBidirectionalRegistration,
  verifyInboundRequestToken,
  verifySignedAgentCard,
  withErc8004Extension,
  type PrivateEcJwk,
} from "../../src/index.ts";

const REGISTRY = "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";
const AGENT_ID = 42;

async function runLoopbackDemo(): Promise<void> {
  const keyPair = generateEs256KeyPair();
  const cardUrl = "https://concierge.example/.well-known/agent-card.json";
  const jku = "https://concierge.example/.well-known/jwks.json";
  const jwks = buildJwksDocument([keyPair.publishedJwk]);

  const signedCard = signAgentCard(
    withErc8004Extension(
      {
        name: "Harbour Concierge",
        description: "Reservation confirmations and waitlist notifications.",
        version: "1.0.0",
        supportedInterfaces: [
          {
            url: "https://concierge.example/api/a2a",
            protocolBinding: "JSONRPC",
            protocolVersion: "1.0",
          },
        ],
      },
      [{ agentId: AGENT_ID, agentRegistry: REGISTRY }],
    ),
    { privateKey: keyPair.privateKey, kid: keyPair.kid, jku },
  );

  const registrationDoc = buildRegistrationDocument({
    name: "Harbour Concierge",
    description: "Official reservation agent for Harbour Bistro.",
    cardUrl,
    agentId: AGENT_ID,
    agentRegistry: REGISTRY,
    webUrl: "https://concierge.example/",
  });

  const replay = new ReplayCache(100);
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    const rpc = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
      id: string | number;
      method: string;
      params: Record<string, unknown>;
    };
    const addr = server.address() as AddressInfo;
    const targetUrl = `http://127.0.0.1:${addr.port}/api/a2a/agents/pomi_demo00000001`;

    const cardCheck = await verifySignedAgentCard({
      card: signedCard,
      cardUrl,
      resolveJwks: () => jwks,
    });
    assert.equal(cardCheck.ok, true);

    const tokenCheck = await verifyInboundRequestToken({
      authorization: req.headers.authorization,
      targetUrl,
      expectedIssuer: cardUrl,
      keys: cardCheck.keys,
      consumeJti: (k, exp) => replay.consume(k, exp),
    });
    assert.equal(tokenCheck.ok, true);

    const linked = verifyBidirectionalRegistration({
      registrationDoc,
      agentId: cardCheck.registrations[0]!.agentId,
      agentRegistry: cardCheck.registrations[0]!.agentRegistry,
      cardUrl: cardCheck.cardUrl,
    });
    assert.equal(linked, true);

    const task = {
      id: "task_demo_001",
      contextId: "ctx_demo_001",
      status: { state: "TASK_STATE_SUBMITTED", timestamp: new Date().toISOString() },
    };
    res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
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
  const targetUrl = `http://127.0.0.1:${port}/api/a2a/agents/pomi_demo00000001`;

  try {
    const client = createPomiInboundClient({
      cardUrl,
      privateKey: keyPair.privateKey,
      kid: keyPair.kid,
      version: "1.0",
    });

    const sent = await client.sendMessage({
      targetUrl,
      text: "Is the table for four on Friday at 19:00 still wanted?",
    });
    assert.equal(sent.status, 200);
    assert.equal(sent.body.result?.task?.status.state, "TASK_STATE_SUBMITTED");

    const polled = await client.getTask({
      targetUrl,
      taskId: sent.body.result!.task!.id,
    });
    assert.equal(polled.status, 200);
    assert.equal(polled.body.result?.id, "task_demo_001");

    console.log("Signed Agent Card kid:", keyPair.kid);
    console.log("ERC-8004 bidirectional check: verified");
    console.log("Loopback SendMessage state:", sent.body.result?.task?.status.state);
    console.log("Loopback GetTask id:", polled.body.result?.id);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function runLiveCall(): Promise<void> {
  const targetUrl = process.env.POMI_AGENT_URL!;
  const cardUrl = process.env.POMI_CARD_URL;
  const rawJwk = process.env.POMI_PRIVATE_JWK;
  if (!cardUrl || !rawJwk) {
    throw new Error("Live mode requires POMI_AGENT_URL, POMI_CARD_URL, and POMI_PRIVATE_JWK");
  }
  const jwk = JSON.parse(rawJwk) as PrivateEcJwk;
  const privateKey = importPrivateEcJwk(jwk);
  const kid = jwk.kid;
  if (!kid) throw new Error("POMI_PRIVATE_JWK must include kid");

  const client = createPomiInboundClient({ cardUrl, privateKey, kid, version: "1.0" });
  const sent = await client.sendMessage({
    targetUrl,
    text: process.env.POMI_MESSAGE ?? "Hello from Pomi A2A reference client.",
  });
  console.log("HTTP status:", sent.status);
  console.log(JSON.stringify(sent.body, null, 2));
}

if (process.env.POMI_AGENT_URL) {
  await runLiveCall();
} else {
  await runLoopbackDemo();
}
