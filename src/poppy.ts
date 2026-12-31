/**
 * Poppy 1.0 (Personal Agent Protocol) discovery, 2-tier cryptographic request verifier,
 * local test operator signer, and conversation wire interfaces.
 * Wire-compatible with Pomi `server/src/a2a/poppy/{company,identity,conversation}.ts`.
 * Written in flat, interface-based Go style for straightforward Go portability.
 */
import type { KeyObject } from "node:crypto";
import type { JsonObject } from "./jcs.ts";
import {
  generateEs256KeyPair,
  importPublicEcJwk,
  importPublicRsaJwk,
  jwkThumbprint,
  parseCompactJws,
  parseCompactJwsWithAlgs,
  randomId,
  signCompactJws,
  type Es256KeyPair,
  type PublicEcJwk,
  type PublishedEcJwk,
  type SupportedJwsAlg,
} from "./jws.ts";

export const POPPY_VERSION = "1.0";
export const POPPY_CLIENT_PATH = "/api/a2a/poppy/client.json";
export const POPPY_KEYS_PATH = "/api/a2a/poppy/keys.json";
export const POMI_POPPY_CLIENT_ID = "https://pomi.to/api/a2a/poppy/client.json";
export const POMI_POPPY_JWKS_URI = "https://pomi.to/api/a2a/poppy/keys.json";

export const POPPY_DEFAULT_DELEGATION_SECONDS = 6 * 3_600;
export const POPPY_MAX_DELEGATION_SECONDS = 24 * 3_600;
export const POPPY_DEFAULT_CLOCK_SKEW_SECONDS = 60;
export const POPPY_DEFAULT_MAX_SESSION_AGE_SECONDS = 300;

const POPPY_DELEGATION_ALGS: readonly SupportedJwsAlg[] = ["ES256", "PS384"];

export interface HeaderMap {
  [key: string]: string | string[] | undefined;
}

export interface StringMap {
  [key: string]: string;
}

export interface HttpFetch {
  (input: string, init?: RequestInit): Promise<Response>;
}

export interface PoppyDiscoveryProtocol {
  type: string;
  access: string;
  endpoint: string;
}

export interface PoppyOrganization {
  name: string;
  domain: string;
}

export interface PoppyAgentBlock {
  protocols: PoppyDiscoveryProtocol[];
}

export interface PoppyAuthBlock {
  issuer: string;
}

export interface PoppyDiscoveryDocument {
  protocol_version: string;
  organization: PoppyOrganization;
  agent: PoppyAgentBlock;
  auth?: PoppyAuthBlock;
}

export interface PoppyMessageAuthor {
  type: string;
  name?: string;
}

export interface PoppyMessageContext {
  locale?: string;
}

export interface PoppyRequestMessage {
  author: PoppyMessageAuthor;
  text: string;
  context?: PoppyMessageContext;
}

export interface PoppyMessageRequest {
  id: string;
  message: PoppyRequestMessage;
}

export interface PoppyConversationAck {
  conversation_id: string;
}

export interface PoppyEventMessage {
  id?: string;
  role: string;
  author: PoppyMessageAuthor;
  text: string;
  data?: JsonObject;
}

/** Flat Go-style event struct covering `message`, `state`, `authorization`, and `user_requested`. */
export interface PoppyEvent {
  id: string;
  type: string;
  message?: PoppyEventMessage;
  handoff?: string;
  closed?: boolean;
}

export interface PoppyEventsResponse {
  events: PoppyEvent[];
  cursor: string | null;
  has_more: boolean;
  working: boolean;
  responder: string;
  handoff: string;
  closed: boolean;
}

export interface VerifiedPoppySession {
  issuer: string;
  audience: string;
  sessionId: string;
  subject: string;
  jti: string;
  issuedAt: number;
  delegationExpiresAt: number;
}

export interface PoppyVerificationResult {
  ok: boolean;
  session: VerifiedPoppySession;
  code: string;
  detail: string;
}

export interface OperatorKeyResolver {
  (issuer: string, kid: string): Promise<KeyObject | null> | KeyObject | null;
}

export interface JtiConsumer {
  (key: string, expiresAtMs: number): Promise<boolean> | boolean;
}

/**
 * `"default"` keeps `consumeJti` optional. `"strict"` rejects a request when no `consumeJti`
 * is configured, so production deployments cannot silently skip replay consumption.
 */
export type ReplayProfile = "default" | "strict";

export interface VerifyPoppyRequestInput {
  headers: HeaderMap;
  method: string;
  url: string;
  expectedAudience: string;
  resolveOperatorKey: OperatorKeyResolver;
  consumeJti?: JtiConsumer;
  replayProfile?: ReplayProfile;
  allowedIssuers?: readonly string[];
  nowMs?: number;
  clockSkewSeconds?: number;
  maxSessionAgeSeconds?: number;
}

export interface BuildPoppyDiscoveryInput {
  organizationName: string;
  domain: string;
  endpoint: string;
  issuer?: string;
}

export interface OperatorJwksResolverOptions {
  fetchFn?: HttpFetch;
  cacheTtlMs?: number;
  allowInsecureLocalhost?: boolean;
}

export interface PoppyClientDocument {
  client_id: string;
  client_name: string;
  logo_uri: string;
  jwks_uri: string;
  redirect_uris: string[];
  token_endpoint_auth_method: string;
}

export interface PoppyJwksDocument {
  keys: PublishedEcJwk[];
}

export interface PoppySignRequestInput {
  subject: string;
  audience: string;
  method: string;
  url: string;
  nowMs?: number;
}

export interface PoppyOperator {
  clientId: string;
  jwksUri: string;
  clientDocument: PoppyClientDocument;
  jwks: PoppyJwksDocument;
  signRequest(input: PoppySignRequestInput): StringMap;
  endSession(subject: string): void;
}

export interface CreatePoppyOperatorInput {
  origin: string;
  clientName?: string;
  keyPair?: Es256KeyPair;
  delegationSeconds?: number;
}

const EMPTY_SESSION: VerifiedPoppySession = {
  issuer: "",
  audience: "",
  sessionId: "",
  subject: "",
  jti: "",
  issuedAt: 0,
  delegationExpiresAt: 0,
};

function stripSchemeAndPath(rawDomain: string): string {
  let s = rawDomain.trim().toLowerCase();
  if (s.startsWith("https://")) {
    s = s.slice("https://".length);
  } else if (s.startsWith("http://")) {
    s = s.slice("http://".length);
  }
  const slashIdx = s.indexOf("/");
  if (slashIdx >= 0) {
    s = s.slice(0, slashIdx);
  }
  return s;
}

/** Builds a valid `/.well-known/poppy.json` discovery document for a merchant domain. */
export function buildPoppyDiscovery(input: BuildPoppyDiscoveryInput): PoppyDiscoveryDocument {
  const domain = stripSchemeAndPath(input.domain);
  if (!domain) {
    throw new TypeError("domain is required");
  }
  const doc: PoppyDiscoveryDocument = {
    protocol_version: POPPY_VERSION,
    organization: {
      name: input.organizationName.trim(),
      domain,
    },
    agent: {
      protocols: [
        {
          type: "poppy",
          access: "public",
          endpoint: input.endpoint,
        },
      ],
    },
  };
  if (input.issuer) {
    doc.auth = { issuer: input.issuer };
  }
  return doc;
}

function readHeader(headers: HeaderMap, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() !== target) {
      continue;
    }
    const v = headers[k];
    if (Array.isArray(v)) {
      return v[0];
    }
    return v;
  }
  return undefined;
}

function isSupportedPoppyMajor(version: string | undefined): boolean {
  if (!version) {
    return false;
  }
  const trimmed = version.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 2) {
    return false;
  }
  const major = Number(parts[0]);
  const minor = Number(parts[1]);
  return major === 1 && Number.isInteger(minor) && minor >= 0 && `${major}.${minor}` === trimmed;
}

function failVerification(code: string, detail: string): PoppyVerificationResult {
  return {
    ok: false,
    session: EMPTY_SESSION,
    code,
    detail,
  };
}

/** Verifies a 2-tier Poppy 1.0 request (`poppy-version`, `poppy_dlg`, `poppy-session`, `htu`, `htm`, `aud`, replay). */
export async function verifyPoppyRequest(input: VerifyPoppyRequestInput): Promise<PoppyVerificationResult> {
  const version = readHeader(input.headers, "poppy-version");
  if (!isSupportedPoppyMajor(version)) {
    return failVerification("version_unsupported", "Missing or unsupported poppy-version header (expected 1.x)");
  }

  const rawSession = readHeader(input.headers, "poppy-session");
  if (!rawSession) {
    return failVerification("missing_session", "Missing poppy-session header");
  }

  const sessionJws = parseCompactJws(rawSession.trim());
  if (!sessionJws || !sessionJws.payload || sessionJws.header.typ !== "poppy-session+jwt") {
    return failVerification("invalid_session", "Malformed poppy-session ES256 JWT");
  }

  const rawDelegation = sessionJws.header.poppy_dlg;
  if (typeof rawDelegation !== "string" || !rawDelegation) {
    return failVerification("invalid_delegation", "Missing poppy_dlg delegation JWT in session header");
  }

  const delegationJws = parseCompactJwsWithAlgs(rawDelegation, POPPY_DELEGATION_ALGS);
  if (!delegationJws || !delegationJws.payload || delegationJws.header.typ !== "poppy-delegation+jwt") {
    return failVerification("invalid_delegation", "Malformed poppy_dlg ES256/PS384 JWT");
  }

  const nowMs = input.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1_000);
  const skew = input.clockSkewSeconds ?? POPPY_DEFAULT_CLOCK_SKEW_SECONDS;
  const maxAge = input.maxSessionAgeSeconds ?? POPPY_DEFAULT_MAX_SESSION_AGE_SECONDS;

  const dlg = delegationJws.payload;
  const iss = typeof dlg.iss === "string" ? dlg.iss : "";
  const dlgIat = typeof dlg.iat === "number" ? dlg.iat : NaN;
  const dlgExp = typeof dlg.exp === "number" ? dlg.exp : NaN;
  if (!iss || !Number.isFinite(dlgIat) || !Number.isFinite(dlgExp)) {
    return failVerification("invalid_delegation", "Delegation missing iss, iat, or exp");
  }
  if (input.allowedIssuers && !input.allowedIssuers.includes(iss)) {
    return failVerification("unknown_operator_key", `Operator issuer not allowed: ${iss}`);
  }
  if (dlgExp <= dlgIat || dlgExp - dlgIat > POPPY_MAX_DELEGATION_SECONDS) {
    return failVerification("invalid_delegation", "Delegation lifetime exceeds Poppy 24-hour maximum");
  }
  if (dlgIat > nowSec + skew || dlgExp <= nowSec - skew) {
    return failVerification("expired", "Delegation token is expired or not yet valid");
  }

  const cnf = dlg.cnf && typeof dlg.cnf === "object" ? (dlg.cnf as JsonObject) : null;
  const delegatedKey = importPublicEcJwk(cnf ? cnf.jwk : null);
  if (!delegatedKey) {
    return failVerification("invalid_delegation", "Delegation cnf.jwk is not a valid P-256 public key");
  }

  const operatorKey = await input.resolveOperatorKey(iss, delegationJws.header.kid);
  if (!operatorKey) {
    return failVerification("unknown_operator_key", `No operator key found for kid ${delegationJws.header.kid}`);
  }
  if (!delegationJws.verify(operatorKey)) {
    return failVerification("invalid_signature", "Delegation JWT signature failed operator key verification");
  }

  const delegatedThumbprint = jwkThumbprint(delegatedKey.jwk);
  if (sessionJws.header.kid !== delegatedThumbprint) {
    return failVerification("invalid_signature", "Session header kid does not match delegated cnf.jwk thumbprint");
  }
  if (!sessionJws.verify(delegatedKey.key)) {
    return failVerification("invalid_signature", "Session JWT signature failed delegated key verification");
  }

  const claims = sessionJws.payload;
  if (claims.iss !== iss) {
    return failVerification("invalid_session", "Session iss does not match delegation iss");
  }
  if (claims.aud !== input.expectedAudience) {
    return failVerification("audience_mismatch", `Expected aud ${input.expectedAudience}`);
  }
  if (claims.htm !== input.method) {
    return failVerification("method_mismatch", `Expected htm ${input.method}`);
  }

  let expectedHtu = "";
  try {
    const parsed = new URL(input.url);
    expectedHtu = `${parsed.origin}${parsed.pathname}`;
  } catch {
    return failVerification("url_mismatch", "Invalid merchant request URL");
  }
  if (claims.htu !== expectedHtu) {
    return failVerification("url_mismatch", `Expected htu ${expectedHtu}`);
  }

  const sid = typeof claims.sid === "string" ? claims.sid : "";
  const sub = typeof claims.sub === "string" ? claims.sub : "";
  const jti = typeof claims.jti === "string" ? claims.jti : "";
  const iat = typeof claims.iat === "number" ? claims.iat : NaN;
  if (!sid || !sub || !jti || !Number.isFinite(iat)) {
    return failVerification("invalid_session", "Session JWT missing sid, sub, jti, or iat");
  }
  if (iat > nowSec + skew || nowSec - iat > maxAge + skew) {
    return failVerification("expired", "Session JWT iat outside allowed replay window");
  }

  const replayProfile = input.replayProfile ?? "default";
  if (replayProfile !== "default" && replayProfile !== "strict") {
    return failVerification("replay_profile_invalid", "Unknown replayProfile");
  }
  if (replayProfile === "strict" && typeof input.consumeJti !== "function") {
    return failVerification(
      "replay_check_required",
      "Strict replay profile requires a consumeJti callback",
    );
  }

  if (input.consumeJti) {
    const replayExpiresMs = (iat + maxAge + skew) * 1_000;
    const fresh = await input.consumeJti(`${iss}:${jti}`, replayExpiresMs);
    if (!fresh) {
      return failVerification("replay_detected", "Session JWT jti has already been used");
    }
  }

  return {
    ok: true,
    session: {
      issuer: iss,
      audience: input.expectedAudience,
      sessionId: sid,
      subject: sub,
      jti,
      issuedAt: iat,
      delegationExpiresAt: dlgExp,
    },
    code: "",
    detail: "",
  };
}

interface CachedKeySet {
  expiresAt: number;
  keys: Map<string, KeyObject>;
}

export class OperatorJwksCache {
  private readonly fetchFn: HttpFetch;
  private readonly ttlMs: number;
  private readonly allowLocal: boolean;
  private readonly cache: Map<string, CachedKeySet>;

  constructor(options?: OperatorJwksResolverOptions) {
    this.fetchFn = options?.fetchFn ?? (fetch as HttpFetch);
    this.ttlMs = options?.cacheTtlMs ?? 5 * 60_000;
    this.allowLocal = options?.allowInsecureLocalhost === true;
    this.cache = new Map<string, CachedKeySet>();
  }

  private parseAllowedUrl(raw: string): URL | null {
    try {
      const u = new URL(raw);
      if (u.protocol === "https:") {
        return u;
      }
      if (this.allowLocal && u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) {
        return u;
      }
      return null;
    } catch {
      return null;
    }
  }

  private async loadKeys(issuer: string): Promise<Map<string, KeyObject>> {
    const out = new Map<string, KeyObject>();
    const clientUrl = this.parseAllowedUrl(issuer);
    if (!clientUrl) {
      return out;
    }
    const metaRes = await this.fetchFn(clientUrl.href, { headers: { accept: "application/json" } });
    if (!metaRes.ok) {
      return out;
    }
    const meta = (await metaRes.json()) as JsonObject;
    if (meta.client_id !== issuer || typeof meta.jwks_uri !== "string") {
      return out;
    }
    const jwksUrl = this.parseAllowedUrl(meta.jwks_uri);
    if (!jwksUrl || jwksUrl.origin !== clientUrl.origin) {
      return out;
    }
    const jwksRes = await this.fetchFn(jwksUrl.href, { headers: { accept: "application/json" } });
    if (!jwksRes.ok) {
      return out;
    }
    const jwks = (await jwksRes.json()) as JsonObject;
    if (!Array.isArray(jwks.keys)) {
      return out;
    }
    const limit = jwks.keys.length < 20 ? jwks.keys.length : 20;
    for (let i = 0; i < limit; i++) {
      const rawKey = jwks.keys[i];
      const parsed = importPublicEcJwk(rawKey) ?? importPublicRsaJwk(rawKey);
      if (parsed) {
        out.set(parsed.kid, parsed.key);
      }
    }
    return out;
  }

  async resolve(issuer: string, kid: string): Promise<KeyObject | null> {
    const now = Date.now();
    const cached = this.cache.get(issuer);
    if (cached && cached.expiresAt > now) {
      const hit = cached.keys.get(kid);
      if (hit) {
        return hit;
      }
    }
    const keys = await this.loadKeys(issuer);
    this.cache.set(issuer, { expiresAt: now + this.ttlMs, keys });
    return keys.get(kid) ?? null;
  }
}

/** Creates an HTTP-backed JWKS resolver that fetches an operator's `client.json` and `jwks_uri`. */
export function createOperatorJwksResolver(options?: OperatorJwksResolverOptions): OperatorKeyResolver {
  const cache = new OperatorJwksCache(options);
  return (issuer: string, kid: string) => cache.resolve(issuer, kid);
}

interface DelegatedSessionRecord {
  sid: string;
  key: KeyObject;
  kid: string;
  jwk: PublicEcJwk;
  delegation: string;
  expiresAt: number;
}

export class LocalPoppyOperator implements PoppyOperator {
  readonly clientId: string;
  readonly jwksUri: string;
  readonly clientDocument: PoppyClientDocument;
  readonly jwks: PoppyJwksDocument;
  private readonly keyPair: Es256KeyPair;
  private readonly delegationSeconds: number;
  private readonly sessions: Map<string, DelegatedSessionRecord>;

  constructor(input: CreatePoppyOperatorInput) {
    let base = input.origin.trim();
    while (base.endsWith("/")) {
      base = base.slice(0, -1);
    }
    this.keyPair = input.keyPair ?? generateEs256KeyPair();
    const requestedSeconds = input.delegationSeconds ?? POPPY_DEFAULT_DELEGATION_SECONDS;
    const boundedLow = requestedSeconds < 300 ? 300 : requestedSeconds;
    this.delegationSeconds = boundedLow > POPPY_MAX_DELEGATION_SECONDS ? POPPY_MAX_DELEGATION_SECONDS : boundedLow;
    this.clientId = `${base}${POPPY_CLIENT_PATH}`;
    this.jwksUri = `${base}${POPPY_KEYS_PATH}`;
    this.clientDocument = {
      client_id: this.clientId,
      client_name: input.clientName ?? "Pomi",
      logo_uri: `${base}/app/landing/apple-touch-icon.png`,
      jwks_uri: this.jwksUri,
      redirect_uris: [],
      token_endpoint_auth_method: "private_key_jwt",
    };
    this.jwks = { keys: [this.keyPair.publishedJwk] };
    this.sessions = new Map<string, DelegatedSessionRecord>();
  }

  private getOrCreateSession(subject: string, nowSec: number): DelegatedSessionRecord {
    const open = this.sessions.get(subject);
    if (open && open.expiresAt - 120 > nowSec) {
      return open;
    }
    const delegated = generateEs256KeyPair();
    const iat = nowSec - (nowSec % 3_600);
    const exp = iat + this.delegationSeconds;
    const delegation = signCompactJws(
      { typ: "poppy-delegation+jwt", kid: this.keyPair.kid },
      { iss: this.clientId, cnf: { jwk: delegated.jwk }, iat, exp, jti: randomId() },
      this.keyPair.privateKey,
    );
    const created: DelegatedSessionRecord = {
      sid: randomId(),
      key: delegated.privateKey,
      kid: delegated.kid,
      jwk: delegated.jwk,
      delegation,
      expiresAt: exp,
    };
    this.sessions.set(subject, created);
    return created;
  }

  signRequest(input: PoppySignRequestInput): StringMap {
    const nowSec = Math.floor((input.nowMs ?? Date.now()) / 1_000);
    const session = this.getOrCreateSession(input.subject, nowSec);
    const parsed = new URL(input.url);
    const token = signCompactJws(
      { typ: "poppy-session+jwt", kid: session.kid, poppy_dlg: session.delegation },
      {
        iss: this.clientId,
        aud: input.audience,
        sid: session.sid,
        sub: input.subject,
        htm: input.method,
        htu: `${parsed.origin}${parsed.pathname}`,
        iat: nowSec,
        jti: randomId(),
      },
      session.key,
    );
    return {
      "poppy-version": POPPY_VERSION,
      "poppy-session": token,
    };
  }

  endSession(subject: string): void {
    this.sessions.delete(subject);
  }
}

/**
 * Local Poppy 1.0 operator identity signer matching Pomi's exact 2-tier key delegation model.
 * Intended for local merchant integration tests and reference verification.
 */
export function createPoppyOperator(input: CreatePoppyOperatorInput): PoppyOperator {
  return new LocalPoppyOperator(input);
}
