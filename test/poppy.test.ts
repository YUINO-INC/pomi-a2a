import assert from "node:assert/strict";
import { constants, generateKeyPairSync, sign } from "node:crypto";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { createPoppyMerchantServer } from "../examples/poppy-merchant/server.ts";
import {
  ReplayCache,
  createOperatorJwksResolver,
  createPoppyOperator,
  generateEs256KeyPair,
  signCompactJws,
  verifyPoppyRequest,
  type HttpFetch,
  type PoppyDiscoveryDocument,
} from "../src/index.ts";

test("Poppy 1.0 two-tier delegation and session signature round-trips and enforces every security check", async () => {
  const operatorKey = generateEs256KeyPair();
  const operator = createPoppyOperator({
    origin: "https://pomi.to",
    keyPair: operatorKey,
  });
  const resolveOperatorKey = (_iss: string, kid: string) =>
    kid === operatorKey.kid ? operatorKey.publicKey : null;
  const replay = new ReplayCache(100);
  const url = "https://merchant.example/poppy/conversations?wait=25";
  const nowMs = Date.parse("2026-12-28T12:15:00.000Z");

  const headers = operator.signRequest({
    subject: "sub_opaque_123",
    audience: "https://merchant.example",
    method: "POST",
    url,
    nowMs,
  });

  // 1. Valid request succeeds (query string ignored in htu comparison)
  const ok = await verifyPoppyRequest({
    headers,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.session.subject, "sub_opaque_123");
    assert.equal(ok.session.issuer, "https://pomi.to/api/a2a/poppy/client.json");
  }

  // 2. Replaying the exact same signed token fails with replay_detected
  const replayed = await verifyPoppyRequest({
    headers,
    method: "POST",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    consumeJti: (k, exp) => replay.consume(k, exp, nowMs),
    nowMs,
  });
  assert.equal(replayed.ok, false);
  if (!replayed.ok) assert.equal(replayed.code, "replay_detected");

  // 3. Wrong method fails
  const wrongMethod = await verifyPoppyRequest({
    headers,
    method: "GET",
    url,
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    nowMs,
  });
  assert.equal(wrongMethod.ok, false);
  if (!wrongMethod.ok) assert.equal(wrongMethod.code, "method_mismatch");

  // 4. Wrong audience fails
  const wrongAud = await verifyPoppyRequest({
    headers,
    method: "POST",
    url,
    expectedAudience: "https://other.example",
    resolveOperatorKey,
    nowMs,
  });
  assert.equal(wrongAud.ok, false);
  if (!wrongAud.ok) assert.equal(wrongAud.code, "audience_mismatch");

  // 5. Wrong path fails
  const wrongUrl = await verifyPoppyRequest({
    headers,
    method: "POST",
    url: "https://merchant.example/poppy/other",
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    nowMs,
  });
  assert.equal(wrongUrl.ok, false);
  if (!wrongUrl.ok) assert.equal(wrongUrl.code, "url_mismatch");

  // 6. Delegation lifetime > 24h is rejected
  const delegated = generateEs256KeyPair();
  const iat = Math.floor(nowMs / 1_000);
  const overlongDlg = signCompactJws(
    { typ: "poppy-delegation+jwt", kid: operatorKey.kid },
    { iss: operator.clientId, cnf: { jwk: delegated.jwk }, iat, exp: iat + 86_401, jti: "dlg_long" },
    operatorKey.privateKey,
  );
  const badSession = signCompactJws(
    { typ: "poppy-session+jwt", kid: delegated.kid, poppy_dlg: overlongDlg },
    {
      iss: operator.clientId,
      aud: "https://merchant.example",
      sid: "sid_1",
      sub: "sub_1",
      htm: "POST",
      htu: "https://merchant.example/poppy/conversations",
      iat,
      jti: "jti_long",
    },
    delegated.privateKey,
  );
  const overlongRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": badSession },
    method: "POST",
    url: "https://merchant.example/poppy/conversations",
    expectedAudience: "https://merchant.example",
    resolveOperatorKey,
    nowMs,
  });
  assert.equal(overlongRes.ok, false);
  if (!overlongRes.ok) assert.equal(overlongRes.code, "invalid_delegation");
});

test("Poppy 1.0 reference merchant server handles discovery, idempotency, handoff, and subject isolation", async () => {
  const operatorKey = generateEs256KeyPair();
  const operator = createPoppyOperator({
    origin: "https://pomi.to",
    keyPair: operatorKey,
  });

  // Start merchant server on ephemeral loopback port
  let origin = "";
  const server = createPoppyMerchantServer({
    organizationName: "Harbour Bistro",
    origin: "http://127.0.0.1:1",
    resolveOperatorKey: (_iss, kid) => (kid === operatorKey.kid ? operatorKey.publicKey : null),
    allowedIssuers: [operator.clientId],
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));

  origin = `http://127.0.0.1:${port}`;
  const live = createPoppyMerchantServer({
    organizationName: "Harbour Bistro",
    origin,
    resolveOperatorKey: (_iss, kid) => (kid === operatorKey.kid ? operatorKey.publicKey : null),
    allowedIssuers: [operator.clientId],
  });
  await new Promise<void>((resolve) => live.listen(port, "127.0.0.1", resolve));

  try {
    // 1. Discovery document matches exact Poppy 1.0 schema
    const discRes = await fetch(`${origin}/.well-known/poppy.json`);
    assert.equal(discRes.status, 200);
    const disc = (await discRes.json()) as PoppyDiscoveryDocument;
    assert.equal(disc.protocol_version, "1.0");
    assert.equal(disc.organization.domain, `127.0.0.1:${port}`);
    assert.equal(disc.agent.protocols[0]?.endpoint, `${origin}/poppy/conversations`);

    // 2. Start conversation with signed Poppy headers
    const startUrl = `${origin}/poppy/conversations`;
    const firstBody = {
      id: "req_1",
      message: { author: { type: "agent" }, text: "Table for 4 on Friday evening?", context: { locale: "en" } },
    };
    const startRes = await fetch(startUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...operator.signRequest({ subject: "sub_alice", audience: origin, method: "POST", url: startUrl }),
      },
      body: JSON.stringify(firstBody),
    });
    assert.equal(startRes.status, 200);
    const { conversation_id: convId } = (await startRes.json()) as { conversation_id: string };
    assert.ok(convId.startsWith("conv_"));

    // 3. Idempotent retry with identical request id and text returns the same conversation_id
    const retryRes = await fetch(startUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...operator.signRequest({ subject: "sub_alice", audience: origin, method: "POST", url: startUrl }),
      },
      body: JSON.stringify(firstBody),
    });
    assert.equal(retryRes.status, 200);
    assert.equal(((await retryRes.json()) as { conversation_id: string }).conversation_id, convId);

    // 4. Reusing same request id with different text returns 409 request_id_conflict
    const conflictRes = await fetch(startUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...operator.signRequest({ subject: "sub_alice", audience: origin, method: "POST", url: startUrl }),
      },
      body: JSON.stringify({ id: "req_1", message: { author: { type: "agent" }, text: "Different text" } }),
    });
    assert.equal(conflictRes.status, 409);

    // 5. Another subject cannot read Alice's conversation events
    const eventsUrl = `${origin}/poppy/conversations/${convId}/events?wait=0`;
    const otherSubRes = await fetch(eventsUrl, {
      headers: operator.signRequest({ subject: "sub_mallory", audience: origin, method: "GET", url: eventsUrl }),
    });
    assert.equal(otherSubRes.status, 404);

    // 6. Send follow-up requesting human staff and poll events with cursor
    const msgUrl = `${origin}/poppy/conversations/${convId}/messages`;
    const handoffPost = await fetch(msgUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...operator.signRequest({ subject: "sub_alice", audience: origin, method: "POST", url: msgUrl }),
      },
      body: JSON.stringify({ id: "req_2", message: { author: { type: "agent" }, text: "Can I speak with staff?" } }),
    });
    assert.equal(handoffPost.status, 200);

    const eventsRes = await fetch(eventsUrl, {
      headers: operator.signRequest({ subject: "sub_alice", audience: origin, method: "GET", url: eventsUrl }),
    });
    assert.equal(eventsRes.status, 200);
    const page = (await eventsRes.json()) as {
      events: Array<{ type: string; message?: { author?: { type: string; name?: string } } }>;
      cursor: string;
      responder: string;
      handoff: string;
    };
    assert.equal(page.responder, "human");
    assert.equal(page.handoff, "connected");
    assert.ok(page.events.some((ev) => ev.type === "message" && ev.message?.author?.type === "human"));

    // Polling again with the returned cursor yields 0 new events
    const nextUrl = `${origin}/poppy/conversations/${convId}/events?cursor=${page.cursor}&wait=0`;
    const nextRes = await fetch(nextUrl, {
      headers: operator.signRequest({ subject: "sub_alice", audience: origin, method: "GET", url: nextUrl }),
    });
    assert.equal(nextRes.status, 200);
    assert.equal(((await nextRes.json()) as { events: unknown[] }).events.length, 0);
  } finally {
    await new Promise<void>((resolve) => live.close(() => resolve()));
  }
});

test("createOperatorJwksResolver validates origin matching and resolves P-256 keys", async () => {
  const kp = generateEs256KeyPair();
  const operator = createPoppyOperator({ origin: "https://pomi.to", keyPair: kp });
  const mockFetch: HttpFetch = async (input: string) => {
    if (input === operator.clientId) return new Response(JSON.stringify(operator.clientDocument), { status: 200 });
    if (input === operator.jwksUri) return new Response(JSON.stringify(operator.jwks), { status: 200 });
    return new Response("not found", { status: 404 });
  };

  const resolver = createOperatorJwksResolver({ fetchFn: mockFetch });
  const resolved = await resolver(operator.clientId, kp.kid);
  assert.ok(resolved);
  assert.equal(await resolver(operator.clientId, "unknown_kid"), null);
});

function b64Json(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

function signPs384Jwt(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"],
  saltLength = 48,
): string {
  const signingInput = `${b64Json(header)}.${b64Json(claims)}`;
  const sig = sign("sha384", Buffer.from(signingInput, "utf8"), {
    key: privateKey,
    padding: constants.RSA_PKCS1_PSS_PADDING,
    saltLength,
  }).toString("base64url");
  return `${signingInput}.${sig}`;
}

test("Poppy 1.0 accepts PS384-signed delegations (section 5.2) via direct resolver and JWKS, while rejecting algorithm confusion", async () => {
  const nowMs = Date.parse("2026-12-28T12:15:00.000Z");
  const nowSec = Math.floor(nowMs / 1_000);
  const clientId = "https://agent.example/client.json";
  const jwksUri = "https://agent.example/keys.json";
  const company = "https://shop.example";
  const url = `${company}/poppy/conversations`;

  const delegated = generateEs256KeyPair();
  const delegationClaims = {
    iss: clientId,
    cnf: { jwk: delegated.jwk },
    iat: nowSec,
    exp: nowSec + 3_600,
    jti: "dlg-1",
  };

  function sessionWith(delegation: string, jti: string): string {
    return signCompactJws(
      { typ: "poppy-session+jwt", kid: delegated.kid, poppy_dlg: delegation },
      { iss: clientId, aud: company, sid: "s-1", sub: "u-1", htm: "POST", htu: url, iat: nowSec, jti },
      delegated.privateKey,
    );
  }

  // 1. Exact Issue #9 repro: ES256 control + RSA 3072 PS384 delegation both verify ok
  const ecOperator = generateEs256KeyPair();
  const rsaOperator = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const rsaWeak = generateKeyPairSync("rsa", { modulusLength: 1024 });

  const es256Delegation = signCompactJws(
    { typ: "poppy-delegation+jwt", kid: ecOperator.kid },
    delegationClaims,
    ecOperator.privateKey,
  );
  const ps384Delegation = signPs384Jwt(
    { alg: "PS384", typ: "poppy-delegation+jwt", kid: "op-rsa-1" },
    delegationClaims,
    rsaOperator.privateKey,
  );

  const esRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(es256Delegation, "jti-es") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => ecOperator.publicKey,
    nowMs,
  });
  assert.equal(esRes.ok, true);

  const psRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(ps384Delegation, "jti-ps") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => rsaOperator.publicKey,
    nowMs,
  });
  assert.equal(psRes.ok, true);
  assert.equal(psRes.session.issuer, clientId);
  assert.equal(psRes.session.subject, "u-1");
  assert.equal(psRes.session.sessionId, "s-1");
  assert.equal(psRes.session.delegationExpiresAt, nowSec + 3_600);

  // 2. JWKS resolver loads both EC P-256 and RSA (>= 2048-bit) keys and skips weak/non-PS384 RSA keys
  const rsaPubJwk = rsaOperator.publicKey.export({ format: "jwk" });
  const rsaWeakJwk = rsaWeak.publicKey.export({ format: "jwk" });
  const mockFetch: HttpFetch = async (input: string) => {
    if (input === clientId) {
      return new Response(JSON.stringify({ client_id: clientId, jwks_uri: jwksUri }), { status: 200 });
    }
    if (input === jwksUri) {
      return new Response(
        JSON.stringify({
          keys: [
            ecOperator.publishedJwk,
            { kty: "RSA", n: rsaPubJwk.n, e: rsaPubJwk.e, kid: "op-rsa-1", use: "sig", alg: "PS384" },
            { kty: "RSA", n: rsaPubJwk.n, e: rsaPubJwk.e, kid: "op-rsa-no-alg" },
            { kty: "RSA", n: rsaPubJwk.n, e: rsaPubJwk.e, kid: "op-rsa-rs256", use: "sig", alg: "RS256" },
            { kty: "RSA", n: rsaWeakJwk.n, e: rsaWeakJwk.e, kid: "op-rsa-weak", use: "sig", alg: "PS384" },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  };
  const jwksResolver = createOperatorJwksResolver({ fetchFn: mockFetch });

  const psJwksRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(ps384Delegation, "jti-jwks-ps") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: jwksResolver,
    nowMs,
  });
  assert.equal(psJwksRes.ok, true);

  const psNoAlgDelegation = signPs384Jwt(
    { alg: "PS384", typ: "poppy-delegation+jwt", kid: "op-rsa-no-alg" },
    delegationClaims,
    rsaOperator.privateKey,
  );
  const psNoAlgRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(psNoAlgDelegation, "jti-jwks-no-alg") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: jwksResolver,
    nowMs,
  });
  assert.equal(psNoAlgRes.ok, true);

  // Weak RSA and RS256-tagged RSA keys are never imported by OperatorJwksCache
  assert.equal(await jwksResolver(clientId, "op-rsa-rs256"), null);
  assert.equal(await jwksResolver(clientId, "op-rsa-weak"), null);

  // 3. Adversarial: Session JWT MUST remain ES256-only (PS384 on poppy-session is rejected)
  const ps384Session = signPs384Jwt(
    { alg: "PS384", typ: "poppy-session+jwt", kid: "op-rsa-1", poppy_dlg: ps384Delegation },
    { iss: clientId, aud: company, sid: "s-1", sub: "u-1", htm: "POST", htu: url, iat: nowSec, jti: "jti-bad-sess" },
    rsaOperator.privateKey,
  );
  const badSessRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": ps384Session },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => rsaOperator.publicKey,
    nowMs,
  });
  assert.equal(badSessRes.ok, false);
  assert.equal(badSessRes.code, "invalid_session");

  // 4. Adversarial: RS256 / RS384 / none delegations are rejected
  for (const badAlg of ["RS256", "RS384", "none"]) {
    const signingInput = `${b64Json({ alg: badAlg, typ: "poppy-delegation+jwt", kid: "op-rsa-1" })}.${b64Json(delegationClaims)}`;
    const sig =
      badAlg === "none"
        ? "AAAA"
        : sign(badAlg === "RS256" ? "sha256" : "sha384", Buffer.from(signingInput, "utf8"), {
            key: rsaOperator.privateKey,
            padding: constants.RSA_PKCS1_PADDING,
          }).toString("base64url");
    const res = await verifyPoppyRequest({
      headers: { "poppy-version": "1.0", "poppy-session": sessionWith(`${signingInput}.${sig}`, `jti-${badAlg}`) },
      method: "POST",
      url,
      expectedAudience: company,
      resolveOperatorKey: () => rsaOperator.publicKey,
      nowMs,
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "invalid_delegation");
  }

  // 5. Adversarial: Weak RSA (< 2048 bits) delegation is rejected even when returned by custom resolver
  const weakDelegation = signPs384Jwt(
    { alg: "PS384", typ: "poppy-delegation+jwt", kid: "op-rsa-weak" },
    delegationClaims,
    rsaWeak.privateKey,
  );
  const weakRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(weakDelegation, "jti-weak") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => rsaWeak.publicKey,
    nowMs,
  });
  assert.equal(weakRes.ok, false);
  assert.equal(weakRes.code, "invalid_signature");

  // 6. Adversarial: Key/alg mismatch (EC key for PS384, RSA key for ES256) fails
  const ecForPs = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(ps384Delegation, "jti-mismatch-1") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => ecOperator.publicKey,
    nowMs,
  });
  assert.equal(ecForPs.ok, false);
  assert.equal(ecForPs.code, "invalid_signature");

  const rsaForEs = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(es256Delegation, "jti-mismatch-2") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => rsaOperator.publicKey,
    nowMs,
  });
  assert.equal(rsaForEs.ok, false);
  assert.equal(rsaForEs.code, "invalid_signature");

  // 7. Adversarial: Wrong salt length (32 and 64) and tampered delegation payload fail
  for (const badSalt of [32, 64]) {
    const badSaltDlg = signPs384Jwt(
      { alg: "PS384", typ: "poppy-delegation+jwt", kid: "op-rsa-1" },
      delegationClaims,
      rsaOperator.privateKey,
      badSalt,
    );
    const res = await verifyPoppyRequest({
      headers: { "poppy-version": "1.0", "poppy-session": sessionWith(badSaltDlg, `jti-salt-${badSalt}`) },
      method: "POST",
      url,
      expectedAudience: company,
      resolveOperatorKey: () => rsaOperator.publicKey,
      nowMs,
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "invalid_signature");
  }

  const [dlgHead, , dlgSig] = ps384Delegation.split(".");
  const tamperedDlg = `${dlgHead}.${b64Json({ ...delegationClaims, exp: nowSec + 7_200 })}.${dlgSig}`;
  const tamperedRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(tamperedDlg, "jti-tampered") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => rsaOperator.publicKey,
    nowMs,
  });
  assert.equal(tamperedRes.ok, false);
  assert.equal(tamperedRes.code, "invalid_signature");

  // 8. Adversarial: RSA key in cnf.jwk (delegated key) is rejected — delegated keys remain P-256 only
  const rsaCnfDlg = signPs384Jwt(
    { alg: "PS384", typ: "poppy-delegation+jwt", kid: "op-rsa-1" },
    { ...delegationClaims, cnf: { jwk: { kty: "RSA", n: rsaPubJwk.n, e: rsaPubJwk.e } } },
    rsaOperator.privateKey,
  );
  const rsaCnfRes = await verifyPoppyRequest({
    headers: { "poppy-version": "1.0", "poppy-session": sessionWith(rsaCnfDlg, "jti-rsa-cnf") },
    method: "POST",
    url,
    expectedAudience: company,
    resolveOperatorKey: () => rsaOperator.publicKey,
    nowMs,
  });
  assert.equal(rsaCnfRes.ok, false);
  assert.equal(rsaCnfRes.code, "invalid_delegation");
});
