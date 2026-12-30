/**
 * ES256 (P-256) JWK, RFC 7638 thumbprint, compact JWS/JWT, and bounded replay cache primitives.
 * Zero external dependencies; written in flat, struct-oriented Go style.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type JsonWebKey as CryptoJsonWebKey,
  type KeyObject,
} from "node:crypto";
import type { JsonObject } from "./jcs.ts";

export interface PublicEcJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
}

export interface PublishedEcJwk extends PublicEcJwk {
  kid: string;
  alg: string;
  use: string;
}

export interface PrivateEcJwk extends PublicEcJwk {
  d: string;
  kid?: string;
}

export interface Es256KeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
  jwk: PublicEcJwk;
  kid: string;
  publishedJwk: PublishedEcJwk;
  privateJwk: PrivateEcJwk;
}

export interface JwsHeader {
  alg: string;
  kid: string;
  typ?: string;
  jku?: string;
  poppy_dlg?: string;
  [key: string]: unknown;
}

export interface DetachedJws {
  protected: string;
  signature: string;
}

export interface ImportedPublicKey {
  kid: string;
  jwk: PublicEcJwk;
  key: KeyObject;
}

export interface ParsedJws {
  header: JwsHeader;
  payload: JsonObject | null;
  rawPayload: string;
  signingInput: Buffer;
  signature: Buffer;
  verify(publicKey: KeyObject): boolean;
}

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

/** Generates a cryptographically random base64url identifier (128 bits by default). */
export function randomId(byteLength = 16): string {
  return randomBytes(byteLength).toString("base64url");
}

/** Extracts the minimal P-256 public JWK members from a public or private EC key. */
export function exportPublicJwk(key: KeyObject): PublicEcJwk {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  const exported = pub.export({ format: "jwk" });
  if (
    exported.kty !== "EC" ||
    exported.crv !== "P-256" ||
    typeof exported.x !== "string" ||
    typeof exported.y !== "string"
  ) {
    throw new TypeError("Expected an EC P-256 key");
  }
  return { kty: "EC", crv: "P-256", x: exported.x, y: exported.y };
}

/** Computes the RFC 7638 SHA-256 JWK thumbprint for a P-256 public key. */
export function jwkThumbprint(jwk: PublicEcJwk): string {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return createHash("sha256").update(canonical, "utf8").digest("base64url");
}

/** Generates a fresh P-256 signing key pair with its RFC 7638 key identifier. */
export function generateEs256KeyPair(): Es256KeyPair {
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = exportPublicJwk(pair.publicKey);
  const kid = jwkThumbprint(jwk);
  const exportedPriv = pair.privateKey.export({ format: "jwk" });
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    jwk,
    kid,
    publishedJwk: {
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      kid,
      alg: "ES256",
      use: "sig",
    },
    privateJwk: {
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      d: String(exportedPriv.d),
      kid,
    },
  };
}

/** Imports a private P-256 JWK into a Node KeyObject. */
export function importPrivateEcJwk(jwk: PrivateEcJwk): KeyObject {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y || !jwk.d) {
    throw new TypeError("Invalid P-256 private JWK");
  }
  const raw: CryptoJsonWebKey = {
    kty: jwk.kty,
    crv: jwk.crv,
    x: jwk.x,
    y: jwk.y,
    d: jwk.d,
  };
  return createPrivateKey({ key: raw, format: "jwk" });
}

/** Validates and imports a public P-256 JWK from a JWKS or `cnf.jwk` claim. */
export function importPublicEcJwk(raw: unknown): ImportedPublicKey | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const rec = raw as JsonObject;
  if (rec.kty !== "EC" || rec.crv !== "P-256") {
    return null;
  }
  if (typeof rec.x !== "string" || typeof rec.y !== "string" || !rec.x || !rec.y) {
    return null;
  }
  if (rec.use !== undefined && rec.use !== "sig") {
    return null;
  }
  const jwk: PublicEcJwk = { kty: "EC", crv: "P-256", x: rec.x, y: rec.y };
  let kid = "";
  if (typeof rec.kid === "string" && rec.kid.trim()) {
    kid = rec.kid;
  } else {
    kid = jwkThumbprint(jwk);
  }
  try {
    const cryptoJwk: CryptoJsonWebKey = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
    const key = createPublicKey({ key: cryptoJwk, format: "jwk" });
    return { kid, jwk, key };
  } catch {
    return null;
  }
}

/** Signs a compact ES256 JWS/JWT using IEEE P1363 raw 64-byte signature encoding. */
export function signCompactJws(
  header: JsonObject,
  claims: JsonObject,
  privateKey: KeyObject,
): string {
  const fullHeader: JsonObject = { alg: "ES256" };
  for (const k of Object.keys(header)) {
    fullHeader[k] = header[k];
  }
  const signingInput = `${encodeBase64UrlJson(fullHeader)}.${encodeBase64UrlJson(claims)}`;
  const sig = sign("sha256", Buffer.from(signingInput, "utf8"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return `${signingInput}.${sig}`;
}

/** Signs raw payload bytes into a detached ES256 JWS (`protected` header + `signature`). */
export function signDetachedJws(
  header: JsonObject,
  payloadBytes: Buffer | string,
  privateKey: KeyObject,
): DetachedJws {
  const fullHeader: JsonObject = { alg: "ES256" };
  for (const k of Object.keys(header)) {
    fullHeader[k] = header[k];
  }
  const protectedHeader = encodeBase64UrlJson(fullHeader);
  let encodedPayload = "";
  if (Buffer.isBuffer(payloadBytes)) {
    encodedPayload = payloadBytes.toString("base64url");
  } else {
    encodedPayload = Buffer.from(payloadBytes, "utf8").toString("base64url");
  }
  const signingInput = `${protectedHeader}.${encodedPayload}`;
  const signature = sign("sha256", Buffer.from(signingInput, "utf8"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return { protected: protectedHeader, signature };
}

/** Verifies a parsed ES256 JWS against a public P-256 key. */
export function verifyCompactJws(parsed: ParsedJws, publicKey: KeyObject): boolean {
  return verify(
    "sha256",
    parsed.signingInput,
    { key: publicKey, dsaEncoding: "ieee-p1363" },
    parsed.signature,
  );
}

class CompactJws implements ParsedJws {
  header: JwsHeader;
  payload: JsonObject | null;
  rawPayload: string;
  signingInput: Buffer;
  signature: Buffer;

  constructor(
    header: JwsHeader,
    payload: JsonObject | null,
    rawPayload: string,
    signingInput: Buffer,
    signature: Buffer,
  ) {
    this.header = header;
    this.payload = payload;
    this.rawPayload = rawPayload;
    this.signingInput = signingInput;
    this.signature = signature;
  }

  verify(publicKey: KeyObject): boolean {
    return verifyCompactJws(this, publicKey);
  }
}

/** Parses a compact 3-segment ES256 JWS and exposes cryptographic verification against a public key. */
export function parseCompactJws(compact: string): ParsedJws | null {
  const parts = compact.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const rawHeader = parts[0] ?? "";
  const rawPayload = parts[1] ?? "";
  const rawSig = parts[2] ?? "";
  if (!isBase64UrlSegment(rawHeader) || !isBase64UrlSegment(rawPayload) || !isBase64UrlSegment(rawSig)) {
    return null;
  }
  const decodedHeader = decodeBase64UrlObject(rawHeader);
  if (
    !decodedHeader ||
    decodedHeader.alg !== "ES256" ||
    typeof decodedHeader.kid !== "string" ||
    !decodedHeader.kid ||
    "crit" in decodedHeader
  ) {
    return null;
  }
  const header: JwsHeader = {
    ...decodedHeader,
    alg: "ES256",
    kid: decodedHeader.kid,
  };
  const payload = decodeBase64UrlObject(rawPayload);
  const signature = Buffer.from(rawSig, "base64url");
  const signingInput = Buffer.from(`${rawHeader}.${rawPayload}`, "utf8");
  return new CompactJws(header, payload, rawPayload, signingInput, signature);
}

export interface ReplayStore {
  consume(key: string, expiresAtMs: number, nowMs?: number): boolean;
  prune(nowMs?: number): number;
  count(): number;
}

const DEFAULT_REPLAY_CACHE_MAX_ENTRIES = 10_000;
const MIN_REPLAY_CACHE_MAX_ENTRIES = 16;

/**
 * Bounded, fail-closed in-memory replay cache keyed by single-use `jti` values.
 * Never evicts unexpired entries when full; new tokens are rejected until expired entries clear.
 */
export class ReplayCache implements ReplayStore {
  private readonly entries: Map<string, number>;
  private readonly maxEntries: number;

  constructor(maxEntries = DEFAULT_REPLAY_CACHE_MAX_ENTRIES) {
    this.entries = new Map<string, number>();
    if (!Number.isFinite(maxEntries)) {
      this.maxEntries =
        maxEntries === Number.NEGATIVE_INFINITY
          ? MIN_REPLAY_CACHE_MAX_ENTRIES
          : DEFAULT_REPLAY_CACHE_MAX_ENTRIES;
    } else {
      const floored = Math.floor(maxEntries);
      this.maxEntries = floored < MIN_REPLAY_CACHE_MAX_ENTRIES ? MIN_REPLAY_CACHE_MAX_ENTRIES : floored;
    }
  }

  /** Removes all expired entries (`exp <= nowMs`) and returns how many were pruned. */
  prune(nowMs = Date.now()): number {
    if (!Number.isFinite(nowMs)) {
      return 0;
    }
    let removed = 0;
    for (const [k, exp] of this.entries) {
      if (exp <= nowMs) {
        this.entries.delete(k);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Records a unique key until `expiresAtMs`.
   * Returns `false` if inputs are invalid or already expired, if the key is already active (`existing > nowMs`),
   * or if the cache is full of unexpired entries (fail-closed).
   */
  consume(key: string, expiresAtMs: number, nowMs = Date.now()): boolean {
    if (
      typeof key !== "string" ||
      !key ||
      !Number.isFinite(expiresAtMs) ||
      !Number.isFinite(nowMs) ||
      expiresAtMs <= nowMs
    ) {
      return false;
    }
    const existing = this.entries.get(key);
    if (existing !== undefined) {
      if (existing > nowMs) {
        return false;
      }
      this.entries.delete(key);
    }
    if (this.entries.size >= this.maxEntries) {
      this.prune(nowMs);
      if (this.entries.size >= this.maxEntries) {
        return false;
      }
    }
    this.entries.set(key, expiresAtMs);
    return true;
  }

  count(): number {
    return this.entries.size;
  }

  get size(): number {
    return this.entries.size;
  }
}
