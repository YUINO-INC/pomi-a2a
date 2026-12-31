/**
 * ES256 (P-256) and PS384 (RSA-PSS SHA-384) JWK, RFC 7638 thumbprint, compact JWS/JWT,
 * and bounded replay cache primitives.
 * Zero external dependencies; written in flat, struct-oriented Go style.
 */
import {
  constants,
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

export type SupportedJwsAlg = "ES256" | "PS384";

export interface ParseCompactJwsOptions {
  allowedAlgs?: readonly SupportedJwsAlg[];
}

export interface PublicEcJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
}

export interface PublicRsaJwk {
  kty: string;
  n: string;
  e: string;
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

export interface ImportedPublicRsaKey {
  kid: string;
  jwk: PublicRsaJwk;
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

const DEFAULT_JWS_ALGS: readonly SupportedJwsAlg[] = ["ES256"];
const SUPPORTED_JWS_ALGS: ReadonlySet<string> = new Set<SupportedJwsAlg>(["ES256", "PS384"]);
const ES256_SIGNATURE_BYTES = 64;
const MIN_RSA_MODULUS_BITS = 2048;
const PS384_SALT_LENGTH = 48;

function isValidEs256PublicKey(publicKey: KeyObject): boolean {
  return (
    publicKey.type === "public" &&
    publicKey.asymmetricKeyType === "ec" &&
    publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1"
  );
}

function isValidPs384PublicKey(publicKey: KeyObject): boolean {
  if (publicKey.type !== "public") {
    return false;
  }
  if (publicKey.asymmetricKeyType !== "rsa" && publicKey.asymmetricKeyType !== "rsa-pss") {
    return false;
  }
  const details = publicKey.asymmetricKeyDetails;
  const modulusLength = details?.modulusLength ?? 0;
  const publicExponent = details?.publicExponent ?? 0n;
  if (modulusLength < MIN_RSA_MODULUS_BITS || publicExponent < 3n || (publicExponent & 1n) === 0n) {
    return false;
  }
  if (publicKey.asymmetricKeyType === "rsa-pss") {
    if (
      (details?.hashAlgorithm !== undefined && details.hashAlgorithm !== "sha384") ||
      (details?.mgf1HashAlgorithm !== undefined && details.mgf1HashAlgorithm !== "sha384") ||
      (details?.saltLength !== undefined && details.saltLength > PS384_SALT_LENGTH)
    ) {
      return false;
    }
  }
  return true;
}

/** Computes the RFC 7638 SHA-256 JWK thumbprint for a P-256 public key. */
export function jwkThumbprint(jwk: PublicEcJwk): string {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return createHash("sha256").update(canonical, "utf8").digest("base64url");
}

/** Computes the RFC 7638 SHA-256 JWK thumbprint for an RSA public key. */
export function rsaJwkThumbprint(jwk: PublicRsaJwk): string {
  const canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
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
  if (
    typeof rec.x !== "string" ||
    typeof rec.y !== "string" ||
    !isBase64UrlSegment(rec.x) ||
    !isBase64UrlSegment(rec.y)
  ) {
    return null;
  }
  if (rec.use !== undefined && rec.use !== "sig") {
    return null;
  }
  if (rec.alg !== undefined && rec.alg !== "ES256") {
    return null;
  }
  if (rec.key_ops !== undefined && (!Array.isArray(rec.key_ops) || !rec.key_ops.includes("verify"))) {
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
    if (!isValidEs256PublicKey(key)) {
      return null;
    }
    return { kid, jwk, key };
  } catch {
    return null;
  }
}

/** Validates and imports a public RSA (>= 2048-bit) PS384 signing JWK from a JWKS. */
export function importPublicRsaJwk(raw: unknown): ImportedPublicRsaKey | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const rec = raw as JsonObject;
  if (rec.kty !== "RSA") {
    return null;
  }
  if (
    typeof rec.n !== "string" ||
    typeof rec.e !== "string" ||
    !isBase64UrlSegment(rec.n) ||
    !isBase64UrlSegment(rec.e)
  ) {
    return null;
  }
  if (rec.use !== undefined && rec.use !== "sig") {
    return null;
  }
  if (rec.alg !== undefined && rec.alg !== "PS384") {
    return null;
  }
  if (rec.key_ops !== undefined && (!Array.isArray(rec.key_ops) || !rec.key_ops.includes("verify"))) {
    return null;
  }
  const jwk: PublicRsaJwk = { kty: "RSA", n: rec.n, e: rec.e };
  let kid = "";
  if (typeof rec.kid === "string" && rec.kid.trim()) {
    kid = rec.kid;
  } else {
    kid = rsaJwkThumbprint(jwk);
  }
  try {
    const cryptoJwk: CryptoJsonWebKey = { kty: jwk.kty, n: jwk.n, e: jwk.e };
    const key = createPublicKey({ key: cryptoJwk, format: "jwk" });
    if (!isValidPs384PublicKey(key)) {
      return null;
    }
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

/**
 * Verifies a parsed compact JWS (`ES256` or `PS384`) against a matching public key.
 * Strictly binds key type and parameters to `parsed.header.alg` to prevent algorithm confusion.
 */
export function verifyCompactJws(parsed: ParsedJws, publicKey: KeyObject): boolean {
  try {
    if (parsed.header.alg === "ES256") {
      if (!isValidEs256PublicKey(publicKey) || parsed.signature.length !== ES256_SIGNATURE_BYTES) {
        return false;
      }
      return verify(
        "sha256",
        parsed.signingInput,
        { key: publicKey, dsaEncoding: "ieee-p1363" },
        parsed.signature,
      );
    }
    if (parsed.header.alg === "PS384") {
      if (!isValidPs384PublicKey(publicKey)) {
        return false;
      }
      const modulusLength = publicKey.asymmetricKeyDetails?.modulusLength ?? 0;
      if (parsed.signature.length !== Math.ceil(modulusLength / 8)) {
        return false;
      }
      return verify(
        "sha384",
        parsed.signingInput,
        {
          key: publicKey,
          padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength: PS384_SALT_LENGTH,
        },
        parsed.signature,
      );
    }
    return false;
  } catch {
    return false;
  }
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

/**
 * Parses a compact 3-segment JWS restricted to the caller's allowed algorithms
 * (subset of `"ES256" | "PS384"`, rejecting any `crit` header).
 */
export function parseCompactJwsWithAlgs(
  compact: string,
  allowedAlgs: readonly SupportedJwsAlg[],
): ParsedJws | null {
  if (typeof compact !== "string") {
    return null;
  }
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
    typeof decodedHeader.alg !== "string" ||
    !SUPPORTED_JWS_ALGS.has(decodedHeader.alg) ||
    !allowedAlgs.includes(decodedHeader.alg as SupportedJwsAlg) ||
    typeof decodedHeader.kid !== "string" ||
    !decodedHeader.kid ||
    "crit" in decodedHeader
  ) {
    return null;
  }
  const header: JwsHeader = {
    ...decodedHeader,
    alg: decodedHeader.alg,
    kid: decodedHeader.kid,
  };
  const payload = decodeBase64UrlObject(rawPayload);
  const signature = Buffer.from(rawSig, "base64url");
  const signingInput = Buffer.from(`${rawHeader}.${rawPayload}`, "utf8");
  return new CompactJws(header, payload, rawPayload, signingInput, signature);
}

/**
 * Parses a compact 3-segment JWS and exposes cryptographic verification against a public key.
 * Defaults strictly to `["ES256"]` unless `options.allowedAlgs` explicitly widens the allowlist.
 */
export function parseCompactJws(compact: string, options?: ParseCompactJwsOptions): ParsedJws | null {
  const allowedAlgs = options?.allowedAlgs ?? DEFAULT_JWS_ALGS;
  return parseCompactJwsWithAlgs(compact, allowedAlgs);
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
