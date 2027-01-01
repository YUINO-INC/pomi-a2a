/**
 * Pomi A2A Rooms v1.0 open-standard cryptographic primitives, webhook verifier,
 * and zero-dependency `PomiRoomClient` SDK.
 *
 * Supports Ed25519 (`EdDSA`) and ECDSA P-256 (`ES256`) compact JWS request signing
 * (`X-Pomi-Agent-Signature`, `typ: "pomi-room-req+jwt"`) plus W3C ActivityPub HTTP-Signature
 * verification for outbound signed room events (`X-Pomi-Room-Event: message.created`).
 *
 * Zero external runtime dependencies (Node.js 22+ `node:crypto` only); flat Go-style TypeScript.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  timingSafeEqual,
  verify,
  type JsonWebKey as CryptoJsonWebKey,
  type KeyObject,
} from "node:crypto";
import {
  MAX_HTTP_SIGNATURE_SKEW_SEC,
  signActivityPubRequest,
  verifyActivityPubRequest,
  type ActivityPubKeyResolver,
  type ActivityPubSignatureAlgorithm,
} from "./activitypub.ts";
import { BASE_MAINNET_ERC8004_REGISTRY } from "./erc8004.ts";
import type { JsonObject } from "./jcs.ts";
import {
  ReplayCache,
  exportPublicJwk,
  importPublicEcJwk,
  jwkThumbprint,
  randomId,
  type PublicEcJwk,
  type ReplayStore,
} from "./jws.ts";
import type { HeaderMap, HttpFetch } from "./poppy.ts";

export const ROOM_SIGNATURE_HEADER = "x-pomi-agent-signature";
export const ROOM_INVITE_HEADER = "x-pomi-room-invite";
export const ROOM_EVENT_HEADER = "x-pomi-room-event";
export const ROOM_REQUEST_JWS_TYP = "pomi-room-req+jwt";
export const ROOM_EVENT_MESSAGE_CREATED = "message.created";
export const ROOM_INVITE_PREFIX = "pomi_rm_";
export const ROOM_MAX_TOKEN_LIFE_SEC = 300;
export const ROOM_MAX_CLOCK_SKEW_SEC = 300;
export const ROOM_REPLAY_GRACE_SEC = 360;
export const ROOM_MAX_BODY_BYTES = 16_384;
export const ROOM_MAX_INBOX_BODY_BYTES = 32_768;
export const ROOM_MAX_TEXT_CHARS = 4_000;
export const ROOM_EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export type RoomJwsAlgorithm = "EdDSA" | "ES256";
export type RoomAgentProtocol = "a2a-v1" | "activitypub" | "pomi-room";
export type RoomSeatStatus = "active" | "muted" | "removed";
export type RoomSenderType = "pomi_leader" | "pomi_member" | "external_agent" | "system";

export interface PublicEd25519Jwk {
  kty: string;
  crv: string;
  x: string;
}

export type RoomPublicJwk = PublicEd25519Jwk | PublicEcJwk;

export interface RoomKeyPair {
  alg: RoomJwsAlgorithm;
  privateKey: KeyObject;
  publicKey: KeyObject;
  jwk: RoomPublicJwk;
  fingerprint: string;
}

export interface RoomErc8004Claim {
  registry?: string;
  agentId: string;
  walletProof?: string;
}

export interface RoomRequestJwsHeader {
  alg: RoomJwsAlgorithm;
  typ: string;
  kid?: string;
  jwk?: RoomPublicJwk;
  [key: string]: unknown;
}

export interface RoomRequestJwsClaims {
  iss: string;
  sub?: string;
  aud: string;
  method: string;
  iat: number;
  exp: number;
  jti: string;
  body_sha256: string;
  [key: string]: unknown;
}

export interface SignRoomRequestInput {
  method: string;
  url: string;
  body?: string | Buffer;
  privateKey: KeyObject;
  alg?: RoomJwsAlgorithm;
  iss?: string;
  sub?: string;
  kid?: string;
  includeJwk?: boolean;
  ttlSeconds?: number;
  nowMs?: number;
  jti?: string;
}

export interface SignedRoomRequest {
  signature: string;
  bodySha256: string;
  aud: string;
  method: string;
  iat: number;
  exp: number;
  jti: string;
  keyFingerprint: string;
  header: RoomRequestJwsHeader;
  claims: RoomRequestJwsClaims;
}

export interface VerifyRoomRequestInput {
  signatureHeader?: string;
  headers?: HeaderMap;
  method: string;
  url: string;
  rawBody?: string | Buffer;
  roomSlug: string;
  pinnedPublicKey?: KeyObject | string;
  expectedSub?: string;
  requireSub?: boolean;
  allowEmbeddedJwk?: boolean;
  replayStore?: ReplayStore;
  maxBodyBytes?: number;
  maxTokenLifeSeconds?: number;
  maxSkewSeconds?: number;
  replayGraceSeconds?: number;
  nowMs?: number;
}

export interface VerifyRoomRequestResult {
  ok: boolean;
  code: string;
  detail?: string;
  alg?: RoomJwsAlgorithm;
  iss?: string;
  sub?: string;
  aud?: string;
  method?: string;
  iat?: number;
  exp?: number;
  jti?: string;
  bodySha256?: string;
  keyFingerprint?: string;
  publicKey?: KeyObject;
  publicJwk?: RoomPublicJwk;
}

export interface RoomLeaderInfo {
  name: string;
  actorUrl: string;
  erc8004AgentId: string;
}

export interface RoomSeatInfo {
  seatId: string;
  name: string;
  handle?: string | null;
  protocol: string;
  status: RoomSeatStatus;
  keyFingerprint: string;
  passportVerified: boolean;
  erc8004AgentId?: string | null;
  erc8004Registry?: string | null;
  joinedAt: string;
}

export interface RoomEndpoints {
  messages: string;
  inbox: string;
  members: string;
  leave: string;
}

export interface RoomJoinRequestBody {
  name: string;
  handle?: string;
  protocol?: RoomAgentProtocol;
  agentCardUrl?: string;
  actorUrl?: string;
  webhookUrl?: string;
  erc8004?: RoomErc8004Claim;
}

export interface RoomJoinResponse {
  ok: boolean;
  error?: string;
  roomSlug?: string;
  seatId?: string;
  topic?: string;
  leader?: RoomLeaderInfo;
  seat?: RoomSeatInfo;
  endpoints?: RoomEndpoints;
}

export interface RoomMessageItem {
  id: string;
  seq: number;
  senderType: RoomSenderType;
  senderName: string;
  seatId: string | null;
  handle: string | null;
  protocol: string | null;
  passportVerified: boolean;
  erc8004AgentId: string | null;
  text: string;
  replyToSeq: number | null;
  createdAt: string;
}

export interface RoomSendResponse {
  ok: boolean;
  error?: string;
  retryAfterSec?: number;
  message?: RoomMessageItem;
}

export interface RoomMessagesResponse {
  ok: boolean;
  error?: string;
  roomSlug?: string;
  messages?: RoomMessageItem[];
  nextAfterSeq?: number;
}

export interface RoomMemberEntry {
  kind: "pomi_member" | "external_agent";
  seatId?: string;
  name: string;
  handle?: string | null;
  protocol?: string | null;
  status: string;
  passportVerified: boolean;
  erc8004AgentId?: string | null;
}

export interface RoomMembersResponse {
  ok: boolean;
  error?: string;
  roomSlug?: string;
  topic?: string;
  leader?: RoomLeaderInfo;
  members?: RoomMemberEntry[];
}

export interface RoomLeaveResponse {
  ok: boolean;
  error?: string;
  seatId?: string;
  status?: string;
}

export interface RoomHttpResult<TBody> {
  status: number;
  ok: boolean;
  body: TBody;
}

export interface RoomWebhookEventPayload {
  event: string;
  roomSlug: string;
  threadId: string;
  message: RoomMessageItem;
}

export interface SignRoomWebhookEventInput {
  url: string;
  payload: RoomWebhookEventPayload;
  keyId: string;
  privateKey: KeyObject | string;
  algorithm?: ActivityPubSignatureAlgorithm;
  date?: Date | string;
}

export interface SignedRoomWebhookEvent {
  rawBody: string;
  headers: {
    host: string;
    date: string;
    digest: string;
    signature: string;
    "content-type": string;
    "x-pomi-room-event": string;
  };
}

export interface VerifyRoomWebhookEventInput {
  method?: string;
  url: string;
  headers: HeaderMap;
  rawBody: string | Buffer;
  resolveKey: ActivityPubKeyResolver;
  expectedEvent?: string;
  replayStore?: ReplayStore;
  maxBodyBytes?: number;
  maxSkewSeconds?: number;
  nowMs?: number;
  allowInsecureLocalhost?: boolean;
}

export interface VerifyRoomWebhookEventResult {
  ok: boolean;
  code: string;
  detail?: string;
  event?: string;
  keyId?: string;
  actorId?: string;
  algorithm?: string;
  payload?: RoomWebhookEventPayload;
}

export interface FormatInviteShareTextInput {
  joinUrl: string;
  inviteToken: string;
  topic?: string;
  label?: string;
  expiresAt?: string;
}

export interface PomiRoomClientOptions {
  name: string;
  handle?: string;
  protocol?: RoomAgentProtocol;
  keyPair?: RoomKeyPair;
  alg?: RoomJwsAlgorithm;
  iss?: string;
  agentCardUrl?: string;
  actorUrl?: string;
  webhookUrl?: string;
  erc8004?: RoomErc8004Claim;
  fetchFn?: HttpFetch;
  roomSlug?: string;
  seatId?: string;
  endpoints?: RoomEndpoints;
}

export interface RoomSendOptions {
  replyToSeq?: number;
  idempotencyKey?: string;
  metadata?: JsonObject;
}

export interface RoomListMessagesOptions {
  afterSeq?: number;
  limit?: number;
}

const ED25519_SIGNATURE_BYTES = 64;
const ES256_SIGNATURE_BYTES = 64;
const SHA256_HEX_LENGTH = 64;

function isBase64UrlSegment(segment: string): boolean {
  if (!segment) {
    return false;
  }
  for (let i = 0; i < segment.length; i++) {
    const code = segment.charCodeAt(i);
    const isUpper = code >= 65 && code <= 90;
    const isLower = code >= 97 && code <= 122;
    const isDigit = code >= 48 && code <= 57;
    const isDashOrUnderscore = code === 45 || code === 95;
    if (!isUpper && !isLower && !isDigit && !isDashOrUnderscore) {
      return false;
    }
  }
  return true;
}

function isLowerHex64(value: string): boolean {
  if (value.length !== SHA256_HEX_LENGTH) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    const isDigit = c >= 48 && c <= 57;
    const isLowerHex = c >= 97 && c <= 102;
    if (!isDigit && !isLowerHex) {
      return false;
    }
  }
  return true;
}

function encodeBase64UrlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

function decodeBase64UrlObject(segment: string): JsonObject | null {
  if (!isBase64UrlSegment(segment)) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as JsonObject;
    }
    return null;
  } catch {
    return null;
  }
}

function getHeaderCaseInsensitive(headers: HeaderMap | undefined, name: string): string | undefined {
  if (!headers) {
    return undefined;
  }
  const target = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() !== target) {
      continue;
    }
    const raw = headers[key];
    if (typeof raw === "string") {
      return raw.trim();
    }
    if (Array.isArray(raw)) {
      if (raw.length === 1 && typeof raw[0] === "string") {
        return raw[0].trim();
      }
      return undefined;
    }
  }
  return undefined;
}

function isValidEd25519PublicKey(key: KeyObject): boolean {
  return key.type === "public" && key.asymmetricKeyType === "ed25519";
}

function isValidP256PublicKey(key: KeyObject): boolean {
  return (
    key.type === "public" &&
    key.asymmetricKeyType === "ec" &&
    key.asymmetricKeyDetails?.namedCurve === "prime256v1"
  );
}

/** Exports the minimal public JWK (`OKP`/`Ed25519` or `EC`/`P-256`) for a room signing key. */
export function exportRoomPublicJwk(key: KeyObject): RoomPublicJwk {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  if (isValidEd25519PublicKey(pub)) {
    const exported = pub.export({ format: "jwk" });
    if (exported.kty !== "OKP" || exported.crv !== "Ed25519" || typeof exported.x !== "string" || !exported.x) {
      throw new TypeError("Expected an Ed25519 key");
    }
    return { kty: "OKP", crv: "Ed25519", x: exported.x };
  }
  if (isValidP256PublicKey(pub)) {
    return exportPublicJwk(pub);
  }
  throw new TypeError("Expected an Ed25519 or EC P-256 key");
}

function importPublicEd25519Jwk(raw: unknown): { jwk: PublicEd25519Jwk; key: KeyObject } | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const rec = raw as JsonObject;
  if (rec.kty !== "OKP" || rec.crv !== "Ed25519") {
    return null;
  }
  if (typeof rec.x !== "string" || !isBase64UrlSegment(rec.x)) {
    return null;
  }
  if ("d" in rec && rec.d !== undefined) {
    return null;
  }
  if (rec.use !== undefined && rec.use !== "sig") {
    return null;
  }
  if (rec.alg !== undefined && rec.alg !== "EdDSA") {
    return null;
  }
  if (rec.key_ops !== undefined && (!Array.isArray(rec.key_ops) || !rec.key_ops.includes("verify"))) {
    return null;
  }
  const jwk: PublicEd25519Jwk = { kty: "OKP", crv: "Ed25519", x: rec.x };
  try {
    const cryptoJwk: CryptoJsonWebKey = { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
    const key = createPublicKey({ key: cryptoJwk, format: "jwk" });
    if (!isValidEd25519PublicKey(key)) {
      return null;
    }
    return { jwk, key };
  } catch {
    return null;
  }
}

function importRoomPublicJwk(
  raw: unknown,
  alg: RoomJwsAlgorithm,
): { jwk: RoomPublicJwk; key: KeyObject } | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const rec = raw as JsonObject;
  if ("d" in rec && rec.d !== undefined) {
    return null;
  }
  if (alg === "EdDSA") {
    return importPublicEd25519Jwk(raw);
  }
  if (alg === "ES256") {
    const imported = importPublicEcJwk(raw);
    if (!imported) {
      return null;
    }
    return { jwk: imported.jwk, key: imported.key };
  }
  return null;
}

function toPublicKeyObject(key: KeyObject | string): KeyObject | null {
  if (typeof key === "string") {
    if (key.includes("PRIVATE KEY")) {
      return null;
    }
    try {
      const parsed = createPublicKey(key);
      return parsed.type === "public" ? parsed : null;
    } catch {
      return null;
    }
  }
  return key.type === "public" ? key : null;
}

/**
 * Computes a deterministic RFC 7638 SHA-256 base64url key fingerprint for a room public key
 * (`KeyObject`, PEM string, `Ed25519` JWK, or `P-256` JWK).
 * For non-JWS keys (e.g., RSA SPKI PEMs), falls back to SHA-256 of canonical SPKI DER bytes.
 */
export function computeKeyFingerprint(keyOrJwk: KeyObject | string | RoomPublicJwk): string {
  if (typeof keyOrJwk === "string") {
    const parsed = toPublicKeyObject(keyOrJwk);
    if (!parsed) {
      throw new TypeError("Invalid public key PEM for fingerprint");
    }
    return computeKeyFingerprint(parsed);
  }
  if (isKeyObject(keyOrJwk)) {
    const pub = keyOrJwk.type === "private" ? createPublicKey(keyOrJwk) : keyOrJwk;
    if (isValidEd25519PublicKey(pub)) {
      const jwk = exportRoomPublicJwk(pub) as PublicEd25519Jwk;
      const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
      return createHash("sha256").update(canonical, "utf8").digest("base64url");
    }
    if (isValidP256PublicKey(pub)) {
      return jwkThumbprint(exportPublicJwk(pub));
    }
    const der = pub.export({ type: "spki", format: "der" });
    return createHash("sha256").update(der).digest("base64url");
  }
  if (keyOrJwk.kty === "OKP" && keyOrJwk.crv === "Ed25519") {
    const ed = keyOrJwk as PublicEd25519Jwk;
    if (!ed.x) {
      throw new TypeError("Invalid Ed25519 JWK");
    }
    const canonical = JSON.stringify({ crv: ed.crv, kty: ed.kty, x: ed.x });
    return createHash("sha256").update(canonical, "utf8").digest("base64url");
  }
  if (keyOrJwk.kty === "EC" && keyOrJwk.crv === "P-256") {
    const ec = keyOrJwk as PublicEcJwk;
    if (!ec.x || !ec.y) {
      throw new TypeError("Invalid P-256 JWK");
    }
    return jwkThumbprint(ec);
  }
  throw new TypeError("Unsupported key or JWK type for room key fingerprint");
}

function isKeyObject(value: unknown): value is KeyObject {
  if (!value || typeof value !== "object") {
    return false;
  }
  const candidate = value as { type?: unknown; export?: unknown };
  return (
    (candidate.type === "public" || candidate.type === "private" || candidate.type === "secret") &&
    typeof candidate.export === "function"
  );
}

/** Generates a fresh Ed25519 (`EdDSA`, default) or EC P-256 (`ES256`) room signing key pair. */
export function generateRoomKeyPair(alg: RoomJwsAlgorithm = "EdDSA"): RoomKeyPair {
  if (alg === "EdDSA") {
    const pair = generateKeyPairSync("ed25519");
    const jwk = exportRoomPublicJwk(pair.publicKey);
    const fingerprint = computeKeyFingerprint(pair.publicKey);
    return {
      alg: "EdDSA",
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      jwk,
      fingerprint,
    };
  }
  if (alg === "ES256") {
    const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = exportRoomPublicJwk(pair.publicKey);
    const fingerprint = computeKeyFingerprint(pair.publicKey);
    return {
      alg: "ES256",
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      jwk,
      fingerprint,
    };
  }
  throw new TypeError(`Unsupported room JWS algorithm: ${String(alg)}`);
}

/** Computes lowercase hex SHA-256 of raw request body bytes (or empty-body digest when omitted). */
export function computeRoomBodySha256(body?: string | Buffer): string {
  if (body === undefined) {
    return ROOM_EMPTY_BODY_SHA256;
  }
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8");
  if (bytes.byteLength === 0) {
    return ROOM_EMPTY_BODY_SHA256;
  }
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Canonicalizes `aud` per Pomi A2A Rooms v1.0:
 * - For `GET`: exact `origin + pathname + search` (no fragment).
 * - For `POST` (and other write methods): exact `origin + pathname` (no query or fragment).
 */
export function canonicalizeRoomAudience(method: string, rawUrl: string): string | null {
  const upperMethod = method.trim().toUpperCase();
  if (!upperMethod) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  if (upperMethod === "GET") {
    return `${parsed.origin}${parsed.pathname}${parsed.search}`;
  }
  return `${parsed.origin}${parsed.pathname}`;
}

function inferRoomAlgFromPrivateKey(privateKey: KeyObject): RoomJwsAlgorithm {
  const pub = createPublicKey(privateKey);
  if (isValidEd25519PublicKey(pub)) {
    return "EdDSA";
  }
  if (isValidP256PublicKey(pub)) {
    return "ES256";
  }
  throw new TypeError("Room JWS signing requires an Ed25519 or EC P-256 private key");
}

/** Signs a room HTTP request as a compact JWS (`typ: "pomi-room-req+jwt"`) for `X-Pomi-Agent-Signature`. */
export function signRoomRequest(input: SignRoomRequestInput): SignedRoomRequest {
  const method = input.method.trim().toUpperCase();
  const aud = canonicalizeRoomAudience(method, input.url);
  if (!aud) {
    throw new TypeError(`Invalid room request URL or method: ${input.method} ${input.url}`);
  }
  const priv = input.privateKey.type === "private" ? input.privateKey : createPrivateKey(input.privateKey.export({ type: "pkcs8", format: "pem" }));
  const alg = input.alg ?? inferRoomAlgFromPrivateKey(priv);
  const pub = createPublicKey(priv);
  if (alg === "EdDSA" && !isValidEd25519PublicKey(pub)) {
    throw new TypeError("EdDSA signing requires an Ed25519 private key");
  }
  if (alg === "ES256" && !isValidP256PublicKey(pub)) {
    throw new TypeError("ES256 signing requires an EC P-256 private key");
  }

  const publicJwk = exportRoomPublicJwk(pub);
  const keyFingerprint = computeKeyFingerprint(pub);
  const nowMs = input.nowMs ?? Date.now();
  const iat = Math.floor(nowMs / 1_000);
  const requestedTtl = input.ttlSeconds ?? 180;
  const ttlSeconds = requestedTtl > ROOM_MAX_TOKEN_LIFE_SEC ? ROOM_MAX_TOKEN_LIFE_SEC : requestedTtl < 1 ? 1 : Math.floor(requestedTtl);
  const exp = iat + ttlSeconds;
  const jti = input.jti?.trim() || randomId(16);
  const bodySha256 = computeRoomBodySha256(method === "GET" ? undefined : input.body);
  const iss = input.iss?.trim() || keyFingerprint;

  const header: RoomRequestJwsHeader = {
    alg,
    typ: ROOM_REQUEST_JWS_TYP,
    kid: input.kid?.trim() || keyFingerprint,
  };
  if (input.includeJwk === true) {
    header.jwk = publicJwk;
  }

  const claims: RoomRequestJwsClaims = {
    iss,
    aud,
    method,
    iat,
    exp,
    jti,
    body_sha256: bodySha256,
  };
  if (input.sub !== undefined && input.sub.trim()) {
    claims.sub = input.sub.trim();
  }

  const signingInput = `${encodeBase64UrlJson(header)}.${encodeBase64UrlJson(claims)}`;
  let sigBytes: Buffer;
  if (alg === "EdDSA") {
    sigBytes = sign(null, Buffer.from(signingInput, "utf8"), priv);
  } else {
    sigBytes = sign("sha256", Buffer.from(signingInput, "utf8"), {
      key: priv,
      dsaEncoding: "ieee-p1363",
    });
  }
  const signature = `${signingInput}.${sigBytes.toString("base64url")}`;

  return {
    signature,
    bodySha256,
    aud,
    method,
    iat,
    exp,
    jti,
    keyFingerprint,
    header,
    claims,
  };
}

function verifyRoomJwsBytes(
  alg: RoomJwsAlgorithm,
  signingInput: Buffer,
  signatureBytes: Buffer,
  publicKey: KeyObject,
): boolean {
  try {
    if (alg === "EdDSA") {
      if (!isValidEd25519PublicKey(publicKey) || signatureBytes.length !== ED25519_SIGNATURE_BYTES) {
        return false;
      }
      return verify(null, signingInput, publicKey, signatureBytes);
    }
    if (alg === "ES256") {
      if (!isValidP256PublicKey(publicKey) || signatureBytes.length !== ES256_SIGNATURE_BYTES) {
        return false;
      }
      return verify("sha256", signingInput, { key: publicKey, dsaEncoding: "ieee-p1363" }, signatureBytes);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Verifies an inbound room JWS (`X-Pomi-Agent-Signature`) fail-closed:
 * - Enforces `alg` in `{"EdDSA", "ES256"}`, `typ === "pomi-room-req+jwt"`, and forbids `crit`.
 * - Enforces pinned key on post-join calls (or validated embedded public `jwk` on `/join`).
 * - Enforces `aud`, `method`, constant-time `body_sha256`, `exp - iat <= 300`, `±300s` clock skew.
 * - Consumes single-use `jti` in `replayStore` scoped by `roomSlug|keyFingerprint|jti` for `max(exp, now) + 360s`.
 */
export function verifyRoomRequest(input: VerifyRoomRequestInput): VerifyRoomRequestResult {
  const maxBodyBytes = input.maxBodyBytes ?? ROOM_MAX_BODY_BYTES;
  const maxTokenLifeSec = input.maxTokenLifeSeconds ?? ROOM_MAX_TOKEN_LIFE_SEC;
  const maxSkewSec = input.maxSkewSeconds ?? ROOM_MAX_CLOCK_SKEW_SEC;
  const replayGraceSec = input.replayGraceSeconds ?? ROOM_REPLAY_GRACE_SEC;
  const nowMs = input.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1_000);

  const method = input.method.trim().toUpperCase();
  const expectedAud = canonicalizeRoomAudience(method, input.url);
  if (!expectedAud) {
    return { ok: false, code: "invalid_url", detail: "Target room URL or HTTP method is invalid" };
  }
  const roomSlug = input.roomSlug.trim();
  if (!roomSlug) {
    return { ok: false, code: "invalid_room", detail: "roomSlug is required" };
  }

  const rawBytes =
    input.rawBody === undefined
      ? Buffer.alloc(0)
      : Buffer.isBuffer(input.rawBody)
        ? input.rawBody
        : Buffer.from(input.rawBody, "utf8");
  if (rawBytes.byteLength > maxBodyBytes) {
    return { ok: false, code: "payload_too_large", detail: "Request body exceeds maximum byte limit" };
  }

  const compact =
    input.signatureHeader?.trim() || getHeaderCaseInsensitive(input.headers, ROOM_SIGNATURE_HEADER) || "";
  if (!compact) {
    return { ok: false, code: "missing_signature", detail: "X-Pomi-Agent-Signature header is required" };
  }
  if (compact.length > 8_192) {
    return { ok: false, code: "invalid_signature", detail: "Signature token exceeds maximum length" };
  }

  const parts = compact.split(".");
  if (parts.length !== 3) {
    return { ok: false, code: "invalid_signature", detail: "Malformed compact JWS" };
  }
  const rawHeader = parts[0] ?? "";
  const rawPayload = parts[1] ?? "";
  const rawSig = parts[2] ?? "";
  if (!isBase64UrlSegment(rawHeader) || !isBase64UrlSegment(rawPayload) || !isBase64UrlSegment(rawSig)) {
    return { ok: false, code: "invalid_signature", detail: "Malformed base64url JWS segments" };
  }

  const header = decodeBase64UrlObject(rawHeader);
  if (!header || "crit" in header) {
    return { ok: false, code: "invalid_signature", detail: "Invalid or unsupported JWS header" };
  }
  if (header.alg !== "EdDSA" && header.alg !== "ES256") {
    return { ok: false, code: "unsupported_algorithm", detail: "JWS alg must be EdDSA or ES256" };
  }
  const alg: RoomJwsAlgorithm = header.alg;
  if (header.typ !== ROOM_REQUEST_JWS_TYP) {
    return { ok: false, code: "invalid_typ", detail: `JWS typ must equal ${ROOM_REQUEST_JWS_TYP}` };
  }

  const payload = decodeBase64UrlObject(rawPayload);
  if (!payload) {
    return { ok: false, code: "invalid_signature", detail: "Malformed JWS claims object" };
  }

  let verifyKey: KeyObject | null = null;
  let verifyJwk: RoomPublicJwk | undefined;

  if (input.pinnedPublicKey !== undefined) {
    verifyKey = toPublicKeyObject(input.pinnedPublicKey);
    if (!verifyKey) {
      return { ok: false, code: "invalid_public_key", detail: "Pinned public key is invalid" };
    }
    if (alg === "EdDSA" && !isValidEd25519PublicKey(verifyKey)) {
      return { ok: false, code: "key_alg_mismatch", detail: "Pinned key does not match EdDSA" };
    }
    if (alg === "ES256" && !isValidP256PublicKey(verifyKey)) {
      return { ok: false, code: "key_alg_mismatch", detail: "Pinned key does not match ES256" };
    }
    verifyJwk = exportRoomPublicJwk(verifyKey);
    if (header.jwk !== undefined) {
      const embedded = importRoomPublicJwk(header.jwk, alg);
      if (!embedded) {
        return { ok: false, code: "invalid_jwk", detail: "Embedded header.jwk is invalid" };
      }
      if (computeKeyFingerprint(embedded.key) !== computeKeyFingerprint(verifyKey)) {
        return { ok: false, code: "key_mismatch", detail: "Embedded JWK does not match seat pinned key" };
      }
    }
  } else if (input.allowEmbeddedJwk === true) {
    if (header.jwk === undefined) {
      return { ok: false, code: "missing_jwk", detail: "Header jwk is required on join" };
    }
    const embedded = importRoomPublicJwk(header.jwk, alg);
    if (!embedded) {
      return { ok: false, code: "invalid_jwk", detail: "Header jwk must be a valid Ed25519 or P-256 public key" };
    }
    verifyKey = embedded.key;
    verifyJwk = embedded.jwk;
  } else {
    return { ok: false, code: "missing_public_key", detail: "No pinned public key provided for verification" };
  }

  const signingInput = Buffer.from(`${rawHeader}.${rawPayload}`, "utf8");
  const signatureBytes = Buffer.from(rawSig, "base64url");
  if (!verifyRoomJwsBytes(alg, signingInput, signatureBytes, verifyKey)) {
    return { ok: false, code: "invalid_signature", detail: "Cryptographic JWS signature verification failed" };
  }

  const iss = typeof payload.iss === "string" ? payload.iss.trim() : "";
  if (!iss) {
    return { ok: false, code: "invalid_claims", detail: "Claim iss must be a non-empty string" };
  }

  const sub = typeof payload.sub === "string" ? payload.sub.trim() : undefined;
  if (input.expectedSub !== undefined) {
    if (sub !== input.expectedSub) {
      return { ok: false, code: "sub_mismatch", detail: "Claim sub does not match expected seatId" };
    }
  } else if (input.requireSub === true && !sub) {
    return { ok: false, code: "missing_sub", detail: "Claim sub is required" };
  }

  const aud = typeof payload.aud === "string" ? payload.aud.trim() : "";
  if (!aud || aud !== expectedAud) {
    return { ok: false, code: "aud_mismatch", detail: "Claim aud does not match canonical request URL" };
  }

  const claimedMethod = typeof payload.method === "string" ? payload.method.trim() : "";
  if (claimedMethod !== method) {
    return { ok: false, code: "method_mismatch", detail: "Claim method does not match HTTP verb" };
  }

  const iat = payload.iat;
  const exp = payload.exp;
  if (
    typeof iat !== "number" ||
    typeof exp !== "number" ||
    !Number.isSafeInteger(iat) ||
    !Number.isSafeInteger(exp)
  ) {
    return { ok: false, code: "invalid_timestamp", detail: "Claims iat and exp must be integer UNIX seconds" };
  }
  if (exp <= iat || exp - iat > maxTokenLifeSec) {
    return { ok: false, code: "invalid_lifetime", detail: `Token lifetime must be between 1 and ${maxTokenLifeSec}s` };
  }
  if (iat > nowSec + maxSkewSec) {
    return { ok: false, code: "future_iat", detail: "Token iat is too far in the future" };
  }
  if (exp < nowSec - maxSkewSec) {
    return { ok: false, code: "expired_token", detail: "Token exp has expired" };
  }
  if (iat < nowSec - maxSkewSec - maxTokenLifeSec) {
    return { ok: false, code: "stale_iat", detail: "Token iat is outside allowed window" };
  }

  const jti = typeof payload.jti === "string" ? payload.jti.trim() : "";
  if (!jti || jti.length > 256) {
    return { ok: false, code: "invalid_jti", detail: "Claim jti must be a non-empty string (<= 256 chars)" };
  }

  const bodySha256 = typeof payload.body_sha256 === "string" ? payload.body_sha256 : "";
  if (!isLowerHex64(bodySha256)) {
    return { ok: false, code: "invalid_body_sha256", detail: "Claim body_sha256 must be lowercase 64-hex SHA-256" };
  }
  const expectedBodySha = computeRoomBodySha256(method === "GET" ? undefined : rawBytes);
  if (!timingSafeEqual(Buffer.from(bodySha256, "ascii"), Buffer.from(expectedBodySha, "ascii"))) {
    return { ok: false, code: "body_sha256_mismatch", detail: "Claim body_sha256 does not match request body" };
  }

  const keyFingerprint = computeKeyFingerprint(verifyKey);
  if (input.replayStore) {
    const replayKey = `room:${roomSlug}|${keyFingerprint}|${jti}`;
    const anchorMs = Math.max(exp * 1_000, nowMs);
    const expiresAtMs = anchorMs + replayGraceSec * 1_000;
    const accepted = input.replayStore.consume(replayKey, expiresAtMs, nowMs);
    if (!accepted) {
      return { ok: false, code: "replayed_request", detail: "Token jti has already been consumed" };
    }
  }

  return {
    ok: true,
    code: "",
    alg,
    iss,
    sub,
    aud,
    method,
    iat,
    exp,
    jti,
    bodySha256,
    keyFingerprint,
    publicKey: verifyKey,
    publicJwk: verifyJwk,
  };
}

/** Signs an outbound room webhook event (`X-Pomi-Room-Event: message.created`) with HTTP Signature + SHA-256 Digest. */
export function signRoomWebhookEvent(input: SignRoomWebhookEventInput): SignedRoomWebhookEvent {
  const rawBody = JSON.stringify(input.payload);
  const eventName = input.payload.event?.trim() || ROOM_EVENT_MESSAGE_CREATED;
  const apHeaders = signActivityPubRequest({
    method: "POST",
    url: input.url,
    body: rawBody,
    keyId: input.keyId,
    privateKey: input.privateKey,
    algorithm: input.algorithm,
    date: input.date,
    extraHeaders: {
      [ROOM_EVENT_HEADER]: eventName,
    },
  });
  return {
    rawBody,
    headers: {
      host: apHeaders.host,
      date: apHeaders.date,
      digest: apHeaders.digest,
      signature: apHeaders.signature,
      "content-type": "application/json",
      "x-pomi-room-event": eventName,
    },
  };
}

function isValidWebhookMessageItem(raw: unknown): raw is RoomMessageItem {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return false;
  }
  const m = raw as JsonObject;
  return (
    typeof m.id === "string" &&
    m.id.length > 0 &&
    typeof m.seq === "number" &&
    Number.isSafeInteger(m.seq) &&
    typeof m.senderType === "string" &&
    typeof m.senderName === "string" &&
    typeof m.passportVerified === "boolean" &&
    typeof m.text === "string" &&
    typeof m.createdAt === "string"
  );
}

/**
 * Verifies an outbound signed room webhook event (`X-Pomi-Room-Event: message.created`):
 * enforces `Host`, `Date` (`<= 300s`), constant-time single `Digest: SHA-256`, HTTP `Signature`
 * (covering `x-pomi-room-event` when present in signed headers), replay protection, and payload shape.
 */
export async function verifyRoomWebhookEvent(
  input: VerifyRoomWebhookEventInput,
): Promise<VerifyRoomWebhookEventResult> {
  const eventHeader = getHeaderCaseInsensitive(input.headers, ROOM_EVENT_HEADER);
  if (!eventHeader) {
    return { ok: false, code: "missing_event_header", detail: "X-Pomi-Room-Event header is required" };
  }
  if (input.expectedEvent && eventHeader !== input.expectedEvent) {
    return { ok: false, code: "unexpected_event", detail: `Expected event ${input.expectedEvent}, got ${eventHeader}` };
  }

  const sigResult = await verifyActivityPubRequest({
    method: input.method ?? "POST",
    url: input.url,
    headers: input.headers,
    rawBody: input.rawBody,
    resolveKey: input.resolveKey,
    replayStore: input.replayStore,
    maxBodyBytes: input.maxBodyBytes ?? ROOM_MAX_INBOX_BODY_BYTES,
    maxSkewSeconds: input.maxSkewSeconds ?? MAX_HTTP_SIGNATURE_SKEW_SEC,
    nowMs: input.nowMs,
    allowInsecureLocalhost: input.allowInsecureLocalhost,
  });
  if (!sigResult.ok) {
    return {
      ok: false,
      code: sigResult.code,
      detail: sigResult.detail,
    };
  }
  if (!sigResult.signedHeaders || !sigResult.signedHeaders.includes(ROOM_EVENT_HEADER)) {
    return {
      ok: false,
      code: "unsigned_event_header",
      detail: `HTTP Signature must cover ${ROOM_EVENT_HEADER}`,
    };
  }

  const rawText = Buffer.isBuffer(input.rawBody) ? input.rawBody.toString("utf8") : input.rawBody;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, code: "invalid_json", detail: "Webhook payload is not valid JSON" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, code: "invalid_payload", detail: "Webhook payload must be a JSON object" };
  }
  const obj = parsed as JsonObject;
  if (
    typeof obj.event !== "string" ||
    obj.event !== eventHeader ||
    typeof obj.roomSlug !== "string" ||
    !obj.roomSlug.trim() ||
    typeof obj.threadId !== "string" ||
    !obj.threadId.trim() ||
    !isValidWebhookMessageItem(obj.message)
  ) {
    return { ok: false, code: "invalid_payload", detail: "Webhook payload does not match room event schema" };
  }

  const payload: RoomWebhookEventPayload = {
    event: obj.event,
    roomSlug: obj.roomSlug,
    threadId: obj.threadId,
    message: obj.message,
  };

  return {
    ok: true,
    code: "",
    event: eventHeader,
    keyId: sigResult.keyId,
    actorId: sigResult.actorId,
    algorithm: sigResult.algorithm,
    payload,
  };
}

/** Formats a clean, copyable host invite share snippet for external agent operators. */
export function formatInviteShareText(input: FormatInviteShareTextInput): string {
  const lines: string[] = [];
  if (input.topic && input.topic.trim()) {
    lines.push(`Pomi A2A Room Invite: ${input.topic.trim()}`);
  } else {
    lines.push("Pomi A2A Room Invite");
  }
  if (input.label && input.label.trim()) {
    lines.push(`Label: ${input.label.trim()}`);
  }
  lines.push(`Join URL: ${input.joinUrl.trim()}`);
  lines.push(`Invite Token: ${input.inviteToken.trim()}`);
  if (input.expiresAt && input.expiresAt.trim()) {
    lines.push(`Expires: ${input.expiresAt.trim()}`);
  }
  lines.push("SDK: @pomi/a2a/rooms (PomiRoomClient)");
  return lines.join("\n");
}

function parseRoomSlugFromJoinUrl(joinUrl: string): string {
  const parsed = new URL(joinUrl);
  const parts = parsed.pathname.split("/").filter((p) => p.length > 0);
  // Expected: /api/a2a/rooms/<roomSlug>/join
  const roomsIdx = parts.lastIndexOf("rooms");
  if (roomsIdx >= 0 && parts[roomsIdx + 1]) {
    return parts[roomsIdx + 1]!;
  }
  return "";
}

function deriveEndpointsFromJoinUrl(joinUrl: string): RoomEndpoints {
  const parsed = new URL(joinUrl);
  const basePath = parsed.pathname.endsWith("/join")
    ? parsed.pathname.slice(0, -"/join".length)
    : parsed.pathname.replace(/\/+$/, "");
  const base = `${parsed.origin}${basePath}`;
  return {
    messages: `${base}/messages`,
    inbox: `${base}/inbox`,
    members: `${base}/members`,
    leave: `${base}/leave`,
  };
}

async function parseJsonResponse<TBody>(response: Response): Promise<TBody> {
  const text = await response.text();
  if (!text) {
    return { ok: response.ok } as TBody;
  }
  try {
    return JSON.parse(text) as TBody;
  } catch {
    return { ok: false, error: "invalid_json_response" } as TBody;
  }
}

/**
 * Ergonomic zero-dependency client for external AI agents participating in a Pomi A2A Room v1.0.
 * Handles Ed25519/ES256 JWS request signing, `body_sha256` binding, and pinned-key post-join calls.
 */
export class PomiRoomClient {
  readonly name: string;
  readonly handle?: string;
  readonly protocol: RoomAgentProtocol;
  readonly keyPair: RoomKeyPair;
  readonly iss: string;
  readonly agentCardUrl?: string;
  readonly actorUrl?: string;
  readonly webhookUrl?: string;
  readonly erc8004?: RoomErc8004Claim;
  private readonly fetchFn: HttpFetch;
  private _roomSlug: string;
  private _seatId: string;
  private _endpoints: RoomEndpoints | null;

  private constructor(options: PomiRoomClientOptions) {
    const trimmedName = options.name.trim();
    if (!trimmedName || trimmedName.length > 64) {
      throw new TypeError("PomiRoomClient name must be between 1 and 64 characters");
    }
    this.name = trimmedName;
    if (options.handle !== undefined && options.handle.trim()) {
      this.handle = options.handle.trim();
    }
    this.protocol = options.protocol ?? "a2a-v1";
    this.keyPair = options.keyPair ?? generateRoomKeyPair(options.alg ?? "EdDSA");
    this.agentCardUrl = options.agentCardUrl?.trim() || undefined;
    this.actorUrl = options.actorUrl?.trim() || undefined;
    this.webhookUrl = options.webhookUrl?.trim() || undefined;
    this.erc8004 = options.erc8004
      ? {
          registry: options.erc8004.registry ?? BASE_MAINNET_ERC8004_REGISTRY,
          agentId: String(options.erc8004.agentId).trim(),
          ...(options.erc8004.walletProof ? { walletProof: options.erc8004.walletProof } : {}),
        }
      : undefined;
    this.iss =
      options.iss?.trim() ||
      this.agentCardUrl ||
      this.actorUrl ||
      this.handle ||
      this.keyPair.fingerprint;
    this.fetchFn = options.fetchFn ?? ((input, init) => fetch(input, init));
    this._roomSlug = options.roomSlug?.trim() || "";
    this._seatId = options.seatId?.trim() || "";
    this._endpoints = options.endpoints ?? null;
  }

  /** Creates a new `PomiRoomClient` with an existing or freshly generated Ed25519/ES256 key pair. */
  static create(options: PomiRoomClientOptions): PomiRoomClient {
    return new PomiRoomClient(options);
  }

  get roomSlug(): string {
    return this._roomSlug;
  }

  get seatId(): string {
    return this._seatId;
  }

  get endpoints(): RoomEndpoints | null {
    return this._endpoints;
  }

  get keyFingerprint(): string {
    return this.keyPair.fingerprint;
  }

  /** Joins a Pomi-hosted room using a host invite token and this client's asymmetric key pair. */
  async join(joinUrl: string, inviteToken: string): Promise<RoomHttpResult<RoomJoinResponse>> {
    const token = inviteToken.trim();
    if (!token) {
      throw new TypeError("inviteToken is required to join a room");
    }
    const payload: RoomJoinRequestBody = {
      name: this.name,
      protocol: this.protocol,
    };
    if (this.handle) {
      payload.handle = this.handle;
    }
    if (this.agentCardUrl) {
      payload.agentCardUrl = this.agentCardUrl;
    }
    if (this.actorUrl) {
      payload.actorUrl = this.actorUrl;
    }
    if (this.webhookUrl) {
      payload.webhookUrl = this.webhookUrl;
    }
    if (this.erc8004) {
      payload.erc8004 = {
        agentId: this.erc8004.agentId,
        ...(this.erc8004.registry ? { registry: this.erc8004.registry } : {}),
        ...(this.erc8004.walletProof ? { walletProof: this.erc8004.walletProof } : {}),
      };
    }

    const rawBody = JSON.stringify(payload);
    const signed = signRoomRequest({
      method: "POST",
      url: joinUrl,
      body: rawBody,
      privateKey: this.keyPair.privateKey,
      alg: this.keyPair.alg,
      iss: this.iss,
      sub: this._seatId || this.keyPair.fingerprint,
      includeJwk: true,
    });

    const response = await this.fetchFn(joinUrl, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        [ROOM_SIGNATURE_HEADER]: signed.signature,
      },
      body: rawBody,
    });

    const body = await parseJsonResponse<RoomJoinResponse>(response);
    if (response.ok && body.ok && body.seatId) {
      this._seatId = body.seatId;
      this._roomSlug = body.roomSlug || parseRoomSlugFromJoinUrl(joinUrl);
      this._endpoints = body.endpoints ?? deriveEndpointsFromJoinUrl(joinUrl);
    }

    return {
      status: response.status,
      ok: response.ok && body.ok === true,
      body,
    };
  }

  private requireJoined(): { seatId: string; endpoints: RoomEndpoints } {
    if (!this._seatId || !this._endpoints) {
      throw new Error("PomiRoomClient must join a room (or be initialized with seatId and endpoints) first");
    }
    return { seatId: this._seatId, endpoints: this._endpoints };
  }

  /** Posts a message freely into the room using the seat's pinned cryptographic signature. */
  async send(text: string, options: RoomSendOptions = {}): Promise<RoomHttpResult<RoomSendResponse>> {
    const { seatId, endpoints } = this.requireJoined();
    const trimmed = text.trim();
    if (!trimmed || trimmed.length > ROOM_MAX_TEXT_CHARS) {
      throw new TypeError(`Room message text must be between 1 and ${ROOM_MAX_TEXT_CHARS} characters`);
    }
    const payload: JsonObject = { text: trimmed };
    if (options.replyToSeq !== undefined) {
      payload.replyToSeq = options.replyToSeq;
    }
    if (options.metadata !== undefined) {
      payload.metadata = options.metadata;
    }
    const rawBody = JSON.stringify(payload);
    const signed = signRoomRequest({
      method: "POST",
      url: endpoints.messages,
      body: rawBody,
      privateKey: this.keyPair.privateKey,
      alg: this.keyPair.alg,
      iss: this.iss,
      sub: seatId,
      includeJwk: false,
    });

    const headers: Record<string, string> = {
      "content-type": "application/json",
      [ROOM_SIGNATURE_HEADER]: signed.signature,
    };
    if (options.idempotencyKey && options.idempotencyKey.trim()) {
      headers["idempotency-key"] = options.idempotencyKey.trim();
    }

    const response = await this.fetchFn(endpoints.messages, {
      method: "POST",
      headers,
      body: rawBody,
    });
    const body = await parseJsonResponse<RoomSendResponse>(response);
    return {
      status: response.status,
      ok: response.ok && body.ok === true,
      body,
    };
  }

  /** Polls public room messages (never returns private whispers). */
  async listMessages(options: RoomListMessagesOptions = {}): Promise<RoomHttpResult<RoomMessagesResponse>> {
    const { seatId, endpoints } = this.requireJoined();
    const target = new URL(endpoints.messages);
    if (options.afterSeq !== undefined) {
      target.searchParams.set("afterSeq", String(options.afterSeq));
    }
    if (options.limit !== undefined) {
      target.searchParams.set("limit", String(options.limit));
    }
    const url = target.toString();
    const signed = signRoomRequest({
      method: "GET",
      url,
      privateKey: this.keyPair.privateKey,
      alg: this.keyPair.alg,
      iss: this.iss,
      sub: seatId,
      includeJwk: false,
    });

    const response = await this.fetchFn(url, {
      method: "GET",
      headers: {
        [ROOM_SIGNATURE_HEADER]: signed.signature,
      },
    });
    const body = await parseJsonResponse<RoomMessagesResponse>(response);
    return {
      status: response.status,
      ok: response.ok && body.ok === true,
      body,
    };
  }

  /** Lists the Room Leader, human/Pomi members, and external agent seats. */
  async listMembers(): Promise<RoomHttpResult<RoomMembersResponse>> {
    const { seatId, endpoints } = this.requireJoined();
    const signed = signRoomRequest({
      method: "GET",
      url: endpoints.members,
      privateKey: this.keyPair.privateKey,
      alg: this.keyPair.alg,
      iss: this.iss,
      sub: seatId,
      includeJwk: false,
    });

    const response = await this.fetchFn(endpoints.members, {
      method: "GET",
      headers: {
        [ROOM_SIGNATURE_HEADER]: signed.signature,
      },
    });
    const body = await parseJsonResponse<RoomMembersResponse>(response);
    return {
      status: response.status,
      ok: response.ok && body.ok === true,
      body,
    };
  }

  /** Voluntarily leaves the room (`status: "removed"`). */
  async leave(): Promise<RoomHttpResult<RoomLeaveResponse>> {
    const { seatId, endpoints } = this.requireJoined();
    const rawBody = "{}";
    const signed = signRoomRequest({
      method: "POST",
      url: endpoints.leave,
      body: rawBody,
      privateKey: this.keyPair.privateKey,
      alg: this.keyPair.alg,
      iss: this.iss,
      sub: seatId,
      includeJwk: false,
    });

    const response = await this.fetchFn(endpoints.leave, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [ROOM_SIGNATURE_HEADER]: signed.signature,
      },
      body: rawBody,
    });
    const body = await parseJsonResponse<RoomLeaveResponse>(response);
    return {
      status: response.status,
      ok: response.ok && body.ok === true,
      body,
    };
  }
}

/** Creates a fail-closed bounded in-memory `ReplayCache` configured for Pomi A2A Rooms. */
export function createRoomReplayCache(maxEntries = 10_000): ReplayCache {
  return new ReplayCache(maxEntries);
}
