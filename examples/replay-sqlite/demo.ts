/**
 * Persistent replay store and strict replay profile example.
 * Runs offline with a temporary SQLite file: node examples/replay-sqlite/demo.ts
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createPoppyOperator,
  generateEs256KeyPair,
  mintInboundRequestToken,
  verifyInboundRequestToken,
  verifyPoppyRequest,
} from "../../src/index.ts";
import { createSqliteReplayStore } from "../../src/replay-sqlite.ts";

const dir = mkdtempSync(join(tmpdir(), "pomi-replay-demo-"));
const path = join(dir, "replay.sqlite");
const nowMs = Date.parse("2026-12-31T00:00:00.000Z");

try {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const targetUrl = "https://in.pomi.to/api/a2a/agents/pomi_abcdef012345";
  const keys = new Map([[kp.kid, kp.publicKey]]);
  const token = mintInboundRequestToken({
    cardUrl,
    targetUrl,
    privateKey: kp.privateKey,
    kid: kp.kid,
    ttlSeconds: 180,
    nowMs,
  });

  const store = createSqliteReplayStore({ path });
  const verifyInbound = (replayProfile: "default" | "strict", withStore: boolean) =>
    verifyInboundRequestToken({
      authorization: `Bearer ${token}`,
      targetUrl,
      expectedIssuer: cardUrl,
      keys,
      consumeJti: withStore ? store.asJtiConsumer(nowMs) : undefined,
      replayProfile,
      nowMs,
    });

  const first = await verifyInbound("strict", true);
  console.log("1. Inbound token, strict profile, SQLite store:", first.ok ? "ACCEPTED" : `REJECTED (${first.code})`);
  assert.equal(first.ok, true);

  const replayed = await verifyInbound("strict", true);
  console.log("2. Same inbound token again:", replayed.ok ? "ACCEPTED" : `REJECTED (${replayed.code})`);
  assert.equal(replayed.code, "used");

  // A restart keeps consumed jti values because they are stored in the SQLite file.
  store.close();
  const reopened = createSqliteReplayStore({ path });
  const afterRestart = await verifyInboundRequestToken({
    authorization: `Bearer ${token}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: reopened.asJtiConsumer(nowMs + 1_000),
    replayProfile: "strict",
    nowMs: nowMs + 1_000,
  });
  console.log(
    "3. Same inbound token after reopening the database:",
    afterRestart.ok ? "ACCEPTED" : `REJECTED (${afterRestart.code})`,
  );
  assert.equal(afterRestart.code, "used");
  reopened.close();

  const missingStore = await verifyInbound("strict", false);
  console.log(
    "4. Strict profile without consumeJti:",
    missingStore.ok ? "ACCEPTED" : `REJECTED (${missingStore.code})`,
  );
  assert.equal(missingStore.code, "replay_check_required");

  const operatorKey = generateEs256KeyPair();
  const operator = createPoppyOperator({ origin: "https://pomi.to", keyPair: operatorKey });
  const url = "https://merchant.example/poppy/conversations";
  const headers = operator.signRequest({
    subject: "sub_demo",
    audience: "https://merchant.example",
    method: "POST",
    url,
    nowMs,
  });
  const poppyStrict = await verifyPoppyRequest({
    headers,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey: (_iss, kid) => (kid === operatorKey.kid ? operatorKey.publicKey : null),
    replayProfile: "strict",
    nowMs,
  });
  console.log(
    "5. Poppy session, strict profile without consumeJti:",
    poppyStrict.ok ? "ACCEPTED" : `REJECTED (${poppyStrict.code})`,
  );
  assert.equal(poppyStrict.code, "replay_check_required");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
