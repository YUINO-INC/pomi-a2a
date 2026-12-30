import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ReplayCache,
  createPoppyOperator,
  generateEs256KeyPair,
  mintInboundRequestToken,
  verifyInboundRequestToken,
  verifyPoppyRequest,
} from "../src/index.ts";
import type { ReplayStore } from "../src/jws.ts";

test("ReplayCache fails closed under cache-flooding attack and never evicts unexpired jtis", () => {
  const cache: ReplayStore = new ReplayCache(16);
  const nowMs = 1_700_000_000_000;
  const expiresAtMs = nowMs + 60_000;

  // Fill all 16 slots with unexpired jtis (jti_0 is the victim's oldest active token)
  for (let i = 0; i < 16; i++) {
    assert.equal(cache.consume(`iss:jti_${i}`, expiresAtMs, nowMs), true);
  }
  assert.equal(cache.count(), 16);

  // 17th fresh token must be rejected fail-closed instead of evicting jti_0
  assert.equal(cache.consume("iss:jti_flood_17", expiresAtMs, nowMs), false);
  assert.equal(cache.count(), 16);

  // Sustained flooding still fails closed and preserves every unexpired entry
  for (let i = 18; i < 64; i++) {
    assert.equal(cache.consume(`iss:jti_flood_${i}`, expiresAtMs, nowMs), false);
  }
  assert.equal(cache.count(), 16);

  // Replaying the 1st (oldest) unexpired jti — and every other active jti — STILL fails
  for (let i = 0; i < 16; i++) {
    assert.equal(cache.consume(`iss:jti_${i}`, expiresAtMs, nowMs + 30_000), false);
  }
  assert.equal(cache.count(), 16);
});

test("ReplayCache recovers automatically by pruning all expired entries once time advances", () => {
  const cache = new ReplayCache(16);
  const t0 = 1_700_000_000_000;

  // First 6 entries expire at t0 + 10s; remaining 10 expire at t0 + 60s
  for (let i = 0; i < 6; i++) {
    assert.equal(cache.consume(`short_${i}`, t0 + 10_000, t0), true);
  }
  for (let i = 0; i < 10; i++) {
    assert.equal(cache.consume(`long_${i}`, t0 + 60_000, t0), true);
  }
  assert.equal(cache.size, 16);

  // 1ms before expiry, cache is still full and fails closed
  assert.equal(cache.consume("fresh_before_expiry", t0 + 60_000, t0 + 9_999), false);
  assert.equal(cache.size, 16);

  // At exact expiry of short_0..short_5, consume() prunes ALL 6 expired entries and admits the new token
  assert.equal(cache.consume("fresh_after_expiry", t0 + 60_000, t0 + 10_000), true);
  assert.equal(cache.size, 11);

  // All 10 unexpired long_* entries remain protected from replay
  for (let i = 0; i < 10; i++) {
    assert.equal(cache.consume(`long_${i}`, t0 + 60_000, t0 + 10_000), false);
  }

  // Remaining 5 freed slots can be filled cleanly, then 17th fails closed again
  for (let i = 0; i < 5; i++) {
    assert.equal(cache.consume(`extra_${i}`, t0 + 60_000, t0 + 10_000), true);
  }
  assert.equal(cache.size, 16);
  assert.equal(cache.consume("overflow_again", t0 + 60_000, t0 + 10_000), false);
});

test("ReplayCache enforces exact expiry boundary (existing === nowMs vs existing > nowMs) and prune() counts", () => {
  const cache = new ReplayCache(16);
  const t0 = 10_000;

  assert.equal(cache.consume("k1", t0 + 1_000, t0), true);
  assert.equal(cache.consume("k2", t0 + 2_000, t0), true);
  assert.equal(cache.consume("k3", t0 + 3_000, t0), true);
  assert.equal(cache.count(), 3);

  // Strictly before expiry (existing > nowMs): replay rejected and prune removes 0
  assert.equal(cache.consume("k1", t0 + 5_000, t0 + 999), false);
  assert.equal(cache.prune(t0 + 999), 0);
  assert.equal(cache.count(), 3);

  // Exact expiry boundary (existing === nowMs): k1 is expired and can be re-consumed
  assert.equal(cache.consume("k1", t0 + 5_000, t0 + 1_000), true);
  // Active again immediately after re-consumption
  assert.equal(cache.consume("k1", t0 + 6_000, t0 + 1_000), false);
  assert.equal(cache.count(), 3);

  // prune() at t0 + 2_000 removes only k2 (exp === nowMs), leaving k1 (t0 + 5_000) and k3 (t0 + 3_000)
  assert.equal(cache.prune(t0 + 2_000), 1);
  assert.equal(cache.count(), 2);
  assert.equal(cache.consume("k3", t0 + 5_000, t0 + 2_999), false);

  // prune() at t0 + 5_000 removes both k3 and k1
  assert.equal(cache.prune(t0 + 5_000), 2);
  assert.equal(cache.count(), 0);
  assert.equal(cache.prune(t0 + 5_000), 0);

  // Re-consuming an expired duplicate jti when the cache is completely full frees its own slot
  for (let i = 0; i < 16; i++) {
    assert.equal(cache.consume(`slot_${i}`, i === 0 ? t0 + 10_000 : t0 + 20_000, t0 + 5_000), true);
  }
  assert.equal(cache.count(), 16);
  assert.equal(cache.consume("slot_0", t0 + 30_000, t0 + 10_000), true);
  assert.equal(cache.count(), 16);
  assert.equal(cache.consume("slot_0", t0 + 30_000, t0 + 10_001), false);
});

test("ReplayCache guards empty keys, already-expired timestamps, non-finite timestamps, and invalid capacities", () => {
  const cache = new ReplayCache(4); // Floors below minimum to 16
  const nowMs = 50_000;

  // Empty key rejected without consuming capacity
  assert.equal(cache.consume("", nowMs + 10_000, nowMs), false);

  // Already-expired timestamps (expiresAtMs <= nowMs) rejected without consuming capacity
  assert.equal(cache.consume("exp_equal", nowMs, nowMs), false);
  assert.equal(cache.consume("exp_past", nowMs - 1, nowMs), false);

  // Non-finite timestamps rejected without consuming capacity
  assert.equal(cache.consume("nan_exp", Number.NaN, nowMs), false);
  assert.equal(cache.consume("inf_exp", Number.POSITIVE_INFINITY, nowMs), false);
  assert.equal(cache.consume("ninf_exp", Number.NEGATIVE_INFINITY, nowMs), false);
  assert.equal(cache.consume("nan_now", nowMs + 10_000, Number.NaN), false);
  assert.equal(cache.consume("inf_now", nowMs + 10_000, Number.POSITIVE_INFINITY), false);
  assert.equal(cache.consume("ninf_now", nowMs + 10_000, Number.NEGATIVE_INFINITY), false);
  assert.equal(cache.count(), 0);

  // Non-finite nowMs must never wipe active entries via consume() or prune()
  assert.equal(cache.consume("victim", nowMs + 10_000, nowMs), true);
  assert.equal(cache.consume("victim", nowMs + 10_000, Number.NaN), false);
  assert.equal(cache.consume("victim", nowMs + 10_000, Number.POSITIVE_INFINITY), false);
  assert.equal(cache.consume("victim", nowMs - 1, nowMs), false);
  assert.equal(cache.prune(Number.NaN), 0);
  assert.equal(cache.prune(Number.POSITIVE_INFINITY), 0);
  assert.equal(cache.prune(Number.NEGATIVE_INFINITY), 0);
  assert.equal(cache.count(), 1);
  // Victim is still intact and protected against replay
  assert.equal(cache.consume("victim", nowMs + 10_000, nowMs + 1), false);

  // Floor capacity check: 15 more keys fit (total 16), 17th fails closed
  for (let i = 1; i < 16; i++) {
    assert.equal(cache.consume(`k_${i}`, nowMs + 10_000, nowMs), true);
  }
  assert.equal(cache.count(), 16);
  assert.equal(cache.consume("k_16", nowMs + 10_000, nowMs), false);

  // Non-finite and fractional constructor capacities stay strictly bounded
  const fractional = new ReplayCache(16.9);
  for (let i = 0; i < 16; i++) {
    assert.equal(fractional.consume(`f_${i}`, nowMs + 10_000, nowMs), true);
  }
  assert.equal(fractional.consume("f_16", nowMs + 10_000, nowMs), false);

  const negInf = new ReplayCache(Number.NEGATIVE_INFINITY);
  for (let i = 0; i < 16; i++) {
    assert.equal(negInf.consume(`n_${i}`, nowMs + 10_000, nowMs), true);
  }
  assert.equal(negInf.consume("n_16", nowMs + 10_000, nowMs), false);

  const nanCap = new ReplayCache(Number.NaN);
  assert.equal(nanCap.consume("ok", nowMs + 10_000, nowMs), true);

  // Prototype-named keys and default wall-clock nowMs work cleanly
  const wall = new ReplayCache(16);
  const future = Date.now() + 60_000;
  assert.equal(wall.consume("__proto__", future), true);
  assert.equal(wall.consume("__proto__", future), false);
  assert.equal(wall.consume("constructor", future), true);
  assert.equal(wall.prune(), 0);
  assert.equal(wall.count(), 2);
});

test("Poppy 1.0 verification fails closed under ReplayCache flooding and blocks victim replay", async () => {
  const operatorKey = generateEs256KeyPair();
  const operator = createPoppyOperator({ origin: "https://pomi.to", keyPair: operatorKey });
  const resolveOperatorKey = (_iss: string, kid: string) =>
    kid === operatorKey.kid ? operatorKey.publicKey : null;
  const replay = new ReplayCache(16);
  const url = "https://merchant.example/poppy/conversations";
  const nowMs = Date.parse("2026-12-28T12:15:00.000Z");

  const victimHeaders = operator.signRequest({
    subject: "sub_victim",
    audience: "https://merchant.example",
    method: "POST",
    url,
    nowMs,
  });
  const victimOk = await verifyPoppyRequest({
    headers: victimHeaders,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(victimOk.ok, true);

  for (let i = 0; i < 15; i++) {
    const headers = operator.signRequest({
      subject: `sub_fill_${i}`,
      audience: "https://merchant.example",
      method: "POST",
      url,
      nowMs,
    });
    const res = await verifyPoppyRequest({
      headers,
      method: "POST",
      url,
      expectedAudience: "https://merchant.example",
      resolveOperatorKey,
      consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
      nowMs,
    });
    assert.equal(res.ok, true);
  }

  const floodHeaders = operator.signRequest({
    subject: "sub_flood",
    audience: "https://merchant.example",
    method: "POST",
    url,
    nowMs,
  });
  const floodRes = await verifyPoppyRequest({
    headers: floodHeaders,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(floodRes.ok, false);
  assert.equal(floodRes.code, "replay_detected");

  const victimReplay = await verifyPoppyRequest({
    headers: victimHeaders,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(victimReplay.ok, false);
  assert.equal(victimReplay.code, "replay_detected");
});

test("Inbound request verification fails closed under ReplayCache flooding and blocks victim replay", async () => {
  const kp = generateEs256KeyPair();
  const cardUrl = "https://agent.example/.well-known/agent-card.json";
  const targetUrl = "https://in.pomi.to/api/a2a/agents/pomi_abcdef012345";
  const keys = new Map([[kp.kid, kp.publicKey]]);
  const replay = new ReplayCache(16);
  const nowMs = Date.parse("2026-12-28T15:00:00.000Z");

  // Victim submits a legitimate signed request
  const victimToken = mintInboundRequestToken({
    cardUrl,
    targetUrl,
    privateKey: kp.privateKey,
    kid: kp.kid,
    ttlSeconds: 180,
    nowMs,
    jti: "victim_jti",
  });
  const victimRes = await verifyInboundRequestToken({
    authorization: `Bearer ${victimToken}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(victimRes.ok, true);

  // Attacker fills the remaining 15 slots, then tries to overflow to evict victim_jti
  for (let i = 0; i < 15; i++) {
    const filler = mintInboundRequestToken({
      cardUrl,
      targetUrl,
      privateKey: kp.privateKey,
      kid: kp.kid,
      ttlSeconds: 180,
      nowMs,
      jti: `filler_${i}`,
    });
    const res = await verifyInboundRequestToken({
      authorization: `Bearer ${filler}`,
      targetUrl,
      expectedIssuer: cardUrl,
      keys,
      consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
      nowMs,
    });
    assert.equal(res.ok, true);
  }

  const overflowToken = mintInboundRequestToken({
    cardUrl,
    targetUrl,
    privateKey: kp.privateKey,
    kid: kp.kid,
    ttlSeconds: 180,
    nowMs,
    jti: "overflow_17",
  });
  const overflowRes = await verifyInboundRequestToken({
    authorization: `Bearer ${overflowToken}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.deepEqual(overflowRes, { ok: false, code: "used" });

  // Victim token replay STILL fails
  const victimReplay = await verifyInboundRequestToken({
    authorization: `Bearer ${victimToken}`,
    targetUrl,
    expectedIssuer: cardUrl,
    keys,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.deepEqual(victimReplay, { ok: false, code: "used" });
});
