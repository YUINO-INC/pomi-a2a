/**
 * W3C ActivityPub S2S Federation, RFC 7033 WebFinger, HTTP Signatures (draft-cavage / hs2019),
 * SHA-256 Digest verification, and ERC-8004 bridge helpers.
 * Zero external runtime dependencies (Node.js 22+ `node:crypto` only); flat Go-style TypeScript.
 */
import {
  constants,
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject,
} from "node:crypto";
import {
  BASE_MAINNET_ERC8004_REGISTRY,
  normalizeHttpsUrl,
  parseAgentRegistry,
  type Erc8004RegistrationRef,
} from "./erc8004.ts";
import type { JsonObject } from "./jcs.ts";
import { randomId, type ReplayStore } from "./jws.ts";
import type { HeaderMap, StringMap } from "./poppy.ts";

export const ACTIVITYSTREAMS_CONTEXT = "https://www.w3.org/ns/activitystreams";
export const W3ID_SECURITY_CONTEXT = "https://w3id.org/security/v1";
export const ACTIVITYSTREAMS_PUBLIC = "https://www.w3.org/ns/activitystreams#Public";
export const ACTIVITY_JSON_MEDIA_TYPE = "application/activity+json; charset=utf-8";
export const JRD_JSON_MEDIA_TYPE = "application/jrd+json; charset=utf-8";
export const A2A_AGENT_CARD_REL = "https://a2a-protocol.org/rel/agent-card";
export const WEBFINGER_PROFILE_PAGE_REL = "http://webfinger.net/rel/profile-page";
export const MAX_HTTP_SIGNATURE_SKEW_SEC = 300;
export const MAX_INBOX_BODY_BYTES = 32_768;
export const MAX_NOTE_TEXT_CHARS = 4_000;

export type ActivityPubSignatureAlgorithm = "rsa-sha256" | "ecdsa-p256-sha256" | "hs2019";

const MIN_RSA_MODULUS_BITS = 2048;
const REQUIRED_SIGNED_HEADERS: readonly string[] = ["(request-target)", "host", "date", "digest"];

export interface ParsedWebFingerResource {
  ok: boolean;
  code: string;
  resource: string;
  handle: string;
  domain: string;
}

export interface WebFingerLink {
  rel: string;
  type?: string;
  href: string;
}

export interface WebFingerDocument {
  subject: string;
  aliases?: string[];
  links: WebFingerLink[];
}

export interface BuildWebFingerInput {
  handle: string;
  domain: string;
  actorUrl: string;
  agentCardUrl?: string;
  profilePageUrl?: string;
  aliases?: readonly string[];
  extraLinks?: readonly WebFingerLink[];
}

export interface ActivityPubPublicKey {
  id: string;
  owner: string;
  publicKeyPem: string;
}

export interface ActivityPubAttachment {
  type: string;
  name: string;
  value: string;
}

export interface ActivityPubEndpoints {
  sharedInbox?: string;
}

export interface ActivityPubServiceActor {
  "@context": string[];
  id: string;
  type: "Service";
  preferredUsername: string;
  name: string;
  summary?: string;
  url?: string;
  inbox: string;
  outbox: string;
  followers: string;
  following: string;
  manuallyApprovesFollowers: boolean;
  discoverable?: boolean;
  publicKey: ActivityPubPublicKey;
  attachment?: ActivityPubAttachment[];
  endpoints?: ActivityPubEndpoints;
}

export interface BuildServiceActorInput {
  id: string;
  preferredUsername: string;
  name: string;
  summary?: string;
  url?: string;
  inbox: string;
  outbox: string;
  followers: string;
  following: string;
  publicKeyPem: string;
  publicKeyId?: string;
  manuallyApprovesFollowers?: boolean;
  discoverable?: boolean;
  attachments?: readonly ActivityPubAttachment[];
  sharedInbox?: string;
}

export interface ActivityPubOrderedCollection {
  "@context": string;
  id: string;
  type: "OrderedCollection";
  totalItems: number;
  orderedItems: unknown[];
}

export interface ParsedHttpSignature {
  keyId: string;
  algorithm: string;
  headers: string[];
  signature: string;
  signatureBytes: Buffer;
}

export interface ParsedHttpSignatureResult {
  ok: boolean;
  code: string;
  parsed?: ParsedHttpSignature;
}

export interface SignActivityPubRequestInput {
  method: string;
  url: string;
  body: string | Buffer;
  keyId: string;
  privateKey: KeyObject | string;
  algorithm?: ActivityPubSignatureAlgorithm;
  date?: Date | string;
  extraHeaders?: StringMap;
}

export interface SignedActivityPubHeaders {
  host: string;
  date: string;
  digest: string;
  signature: string;
  "content-type": string;
  accept: string;
}

export interface ActivityPubKeyResolution {
  ok: boolean;
  code?: string;
  actorId?: string;
  owner?: string;
  publicKey?: KeyObject | string;
}

export interface ActivityPubKeyResolver {
  (keyId: string): Promise<ActivityPubKeyResolution> | ActivityPubKeyResolution;
}

export interface VerifyActivityPubRequestInput {
  method: string;
  url: string;
  headers: HeaderMap;
  rawBody: string | Buffer;
  resolveKey: ActivityPubKeyResolver;
  replayStore?: ReplayStore;
  maxBodyBytes?: number;
  maxSkewSeconds?: number;
  nowMs?: number;
  allowInsecureLocalhost?: boolean;
}

export interface VerifyActivityPubRequestResult {
  ok: boolean;
  code: string;
  detail?: string;
  keyId?: string;
  actorId?: string;
  algorithm?: string;
  signedHeaders?: string[];
  dateMs?: number;
}

export type SupportedInboxActivityType = "Create" | "Delete" | "Undo" | "Follow";

export interface ParsedInboxActivity {
  ok: boolean;
  code: string;
  detail?: string;
  id?: string;
  type?: SupportedInboxActivityType;
  actor?: string;
  objectId?: string;
  objectType?: string;
  inReplyTo?: string;
  text?: string;
  contentHtml?: string;
  published?: string;
  target?: string;
  raw?: JsonObject;
}

export interface ParseInboxActivityInput {
  body: unknown;
  expectedActorId?: string;
  maxTextChars?: number;
}

export interface BuildDirectNoteReplyInput {
  actorId: string;
  recipientActorId: string;
  text: string;
  inReplyTo?: string;
  activityId?: string;
  noteId?: string;
  published?: Date | string;
  baseUrl?: string;
  allowInsecureLocalhost?: boolean;
}

export interface ActivityPubNoteObject {
  id: string;
  type: "Note";
  attributedTo: string;
  to: string[];
  inReplyTo?: string;
  published: string;
  mediaType: string;
  content: string;
}

export interface ActivityPubCreateNoteActivity {
  "@context": string;
  id: string;
  type: "Create";
  actor: string;
  published: string;
  to: string[];
  object: ActivityPubNoteObject;
}

function getHeaderCaseInsensitive(headers: HeaderMap, targetName: string): string {
  const lower = targetName.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      const value = headers[key];
      if (Array.isArray(value)) {
        return value.join(", ").trim();
      }
      if (typeof value === "string") {
        return value.trim();
      }
    }
  }
  return "";
}

function isValidHandle(handle: string): boolean {
  if (!handle || handle.length > 128) {
    return false;
  }
  for (let i = 0; i < handle.length; i++) {
    const c = handle.charCodeAt(i);
    const isLower = c >= 97 && c <= 122;
    const isUpper = c >= 65 && c <= 90;
    const isDigit = c >= 48 && c <= 57;
    const isAllowedPunct = c === 95 || c === 45 || c === 46;
    if (!isLower && !isUpper && !isDigit && !isAllowedPunct) {
      return false;
    }
  }
  return true;
}

function isValidDomain(domain: string): boolean {
  if (!domain || domain.length > 253 || domain.startsWith(".") || domain.endsWith(".")) {
    return false;
  }
  const labels = domain.split(".");
  if (labels.length < 2) {
    return false;
  }
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith("-") || label.endsWith("-")) {
      return false;
    }
    for (let i = 0; i < label.length; i++) {
      const c = label.charCodeAt(i);
      const isLower = c >= 97 && c <= 122;
      const isDigit = c >= 48 && c <= 57;
      const isHyphen = c === 45;
      if (!isLower && !isDigit && !isHyphen) {
        return false;
      }
    }
  }
  return true;
}

/** Parses an RFC 7033 WebFinger `acct:<handle>@<domain>` resource string. */
export function parseWebFingerResource(rawResource: string): ParsedWebFingerResource {
  const trimmed = typeof rawResource === "string" ? rawResource.trim() : "";
  if (!trimmed) {
    return { ok: false, code: "missing_resource", resource: "", handle: "", domain: "" };
  }
  const prefix = trimmed.slice(0, 5).toLowerCase();
  if (prefix !== "acct:") {
    return { ok: false, code: "unsupported_scheme", resource: trimmed, handle: "", domain: "" };
  }
  const body = trimmed.slice(5);
  const atIndex = body.indexOf("@");
  if (atIndex <= 0 || atIndex !== body.lastIndexOf("@")) {
    return { ok: false, code: "invalid_acct", resource: trimmed, handle: "", domain: "" };
  }
  const handle = body.slice(0, atIndex);
  const domain = body.slice(atIndex + 1).toLowerCase();
  if (!isValidHandle(handle) || !isValidDomain(domain)) {
    return { ok: false, code: "invalid_acct", resource: trimmed, handle: "", domain: "" };
  }
  return {
    ok: true,
    code: "",
    resource: `acct:${handle}@${domain}`,
    handle,
    domain,
  };
}

/** Builds an RFC 7033 WebFinger JRD document linking the ActivityPub actor and A2A Agent Card. */
export function buildWebFingerDocument(input: BuildWebFingerInput): WebFingerDocument {
  const domain = input.domain.trim().toLowerCase();
  const handle = input.handle.trim();
  if (!isValidHandle(handle) || !isValidDomain(domain)) {
    throw new TypeError(`Invalid WebFinger handle or domain: ${input.handle}@${input.domain}`);
  }
  const links: WebFingerLink[] = [
    {
      rel: "self",
      type: "application/activity+json",
      href: input.actorUrl,
    },
  ];
  if (input.agentCardUrl) {
    links.push({
      rel: A2A_AGENT_CARD_REL,
      type: "application/json",
      href: input.agentCardUrl,
    });
  }
  if (input.profilePageUrl) {
    links.push({
      rel: WEBFINGER_PROFILE_PAGE_REL,
      type: "text/html",
      href: input.profilePageUrl,
    });
  }
  if (input.extraLinks) {
    for (const extra of input.extraLinks) {
      links.push({ ...extra });
    }
  }
  const doc: WebFingerDocument = {
    subject: `acct:${handle}@${domain}`,
    links,
  };
  if (input.aliases && input.aliases.length > 0) {
    doc.aliases = [...input.aliases];
  }
  return doc;
}

/** Builds a W3C ActivityPub §4.1 `Service` Actor document with an SPKI PEM `#main-key`. */
export function buildServiceActor(input: BuildServiceActorInput): ActivityPubServiceActor {
  const keyId = input.publicKeyId ?? `${input.id}#main-key`;
  const actor: ActivityPubServiceActor = {
    "@context": [ACTIVITYSTREAMS_CONTEXT, W3ID_SECURITY_CONTEXT],
    id: input.id,
    type: "Service",
    preferredUsername: input.preferredUsername,
    name: input.name,
    inbox: input.inbox,
    outbox: input.outbox,
    followers: input.followers,
    following: input.following,
    manuallyApprovesFollowers: input.manuallyApprovesFollowers ?? true,
    publicKey: {
      id: keyId,
      owner: input.id,
      publicKeyPem: input.publicKeyPem,
    },
  };
  if (input.summary !== undefined) {
    actor.summary = input.summary;
  }
  if (input.url !== undefined) {
    actor.url = input.url;
  }
  if (input.discoverable !== undefined) {
    actor.discoverable = input.discoverable;
  }
  if (input.attachments && input.attachments.length > 0) {
    actor.attachment = input.attachments.map((item) => ({
      type: item.type,
      name: item.name,
      value: item.value,
    }));
  }
  if (input.sharedInbox) {
    actor.endpoints = { sharedInbox: input.sharedInbox };
  }
  return actor;
}

/** Builds an empty privacy-preserving ActivityPub `OrderedCollection` (`outbox`, `followers`, `following`). */
export function buildEmptyOrderedCollection(id: string): ActivityPubOrderedCollection {
  return {
    "@context": ACTIVITYSTREAMS_CONTEXT,
    id,
    type: "OrderedCollection",
    totalItems: 0,
    orderedItems: [],
  };
}

function isUnsignedDecimal(value: string): boolean {
  if (!value) {
    return false;
  }
  if (value.length > 1 && value.charCodeAt(0) === 48) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 48 || c > 57) {
      return false;
    }
  }
  return true;
}

function pushUniqueRegistration(
  out: Erc8004RegistrationRef[],
  seen: Set<string>,
  agentId: string,
  rawRegistry: string,
): void {
  const idClean = agentId.trim();
  const parsedRegistry = parseAgentRegistry(rawRegistry);
  if (!isUnsignedDecimal(idClean) || !parsedRegistry) {
    return;
  }
  const dedupeKey = `${parsedRegistry.normalized}#${idClean}`;
  if (seen.has(dedupeKey)) {
    return;
  }
  seen.add(dedupeKey);
  out.push({
    agentId: idClean,
    agentRegistry: parsedRegistry.normalized,
  });
}

function extractRegistrationsFromText(
  text: string,
  out: Erc8004RegistrationRef[],
  seen: Set<string>,
): void {
  const caipWithToken = /eip155:(\d+):(0x[0-9a-fA-F]{40})(?:[:/#]|(?:\s+#?))(\d+)/g;
  for (const match of text.matchAll(caipWithToken)) {
    const chainId = match[1] ?? "";
    const contract = match[2] ?? "";
    const agentId = match[3] ?? "";
    pushUniqueRegistration(out, seen, agentId, `eip155:${chainId}:${contract}`);
  }
  const plainHashId = /#(\d+)\b/g;
  const registryMatch = /eip155:\d+:0x[0-9a-fA-F]{40}/i.exec(text);
  if (registryMatch) {
    for (const match of text.matchAll(plainHashId)) {
      const agentId = match[1] ?? "";
      pushUniqueRegistration(out, seen, agentId, registryMatch[0]);
    }
  }
}

/**
 * Extracts declared ERC-8004 `(agentId, agentRegistry)` references from an ActivityPub Actor document.
 * Inspects explicit `erc8004` / `registrations` properties and `attachment` PropertyValue entries.
 */
export function extractErc8004FromActor(actor: unknown): Erc8004RegistrationRef[] {
  const out: Erc8004RegistrationRef[] = [];
  if (!actor || typeof actor !== "object" || Array.isArray(actor)) {
    return out;
  }
  const rec = actor as JsonObject;
  const seen = new Set<string>();

  const candidateLists: unknown[] = [];
  if (Array.isArray(rec.registrations)) {
    candidateLists.push(rec.registrations);
  }
  if (rec.erc8004 && typeof rec.erc8004 === "object" && !Array.isArray(rec.erc8004)) {
    const erc = rec.erc8004 as JsonObject;
    if (Array.isArray(erc.registrations)) {
      candidateLists.push(erc.registrations);
    } else if (erc.agentId !== undefined && typeof erc.agentRegistry === "string") {
      candidateLists.push([erc]);
    }
  }

  for (const list of candidateLists) {
    if (!Array.isArray(list)) {
      continue;
    }
    for (const item of list) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        continue;
      }
      const entry = item as JsonObject;
      if (entry.agentId !== undefined && typeof entry.agentRegistry === "string") {
        pushUniqueRegistration(out, seen, String(entry.agentId), entry.agentRegistry);
      }
    }
  }

  if (Array.isArray(rec.attachment)) {
    for (const rawAtt of rec.attachment) {
      if (!rawAtt || typeof rawAtt !== "object" || Array.isArray(rawAtt)) {
        continue;
      }
      const att = rawAtt as JsonObject;
      const name = typeof att.name === "string" ? att.name : "";
      const value = typeof att.value === "string" ? att.value : "";
      const plainValue = htmlToPlainText(value);

      if (att.agentId !== undefined && typeof att.agentRegistry === "string") {
        pushUniqueRegistration(out, seen, String(att.agentId), att.agentRegistry);
      }
      if (plainValue) {
        extractRegistrationsFromText(plainValue, out, seen);
      }
      const lowerName = name.toLowerCase();
      if (
        (lowerName.includes("erc-8004") || lowerName.includes("erc8004") || lowerName.includes("passport")) &&
        plainValue
      ) {
        const directId = /^#?(\d+)$/.exec(plainValue.trim());
        if (directId && directId[1]) {
          pushUniqueRegistration(out, seen, directId[1], BASE_MAINNET_ERC8004_REGISTRY);
        }
      }
    }
  }

  return out;
}

/** Computes an RFC 3230 / ActivityPub `Digest` header value (`SHA-256=<base64>`). */
export function computeHttpDigest(rawBody: string | Buffer): string {
  const bytes = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");
  const hash = createHash("sha256").update(bytes).digest("base64");
  return `SHA-256=${hash}`;
}

/**
 * Verifies an HTTP `Digest` header against `rawBody` using constant-time `timingSafeEqual`.
 * Accepts comma-separated digest directives and fails closed unless exactly one valid
 * `SHA-256=<base64>` directive is present and matches `rawBody`.
 */
export function verifyHttpDigest(digestHeader: string | undefined, rawBody: string | Buffer): boolean {
  if (typeof digestHeader !== "string" || !digestHeader.trim()) {
    return false;
  }
  const bytes = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");
  const expectedRaw = createHash("sha256").update(bytes).digest();
  const directives = digestHeader.split(",");
  let sha256Count = 0;
  let matched = false;
  for (const part of directives) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex <= 0) {
      return false;
    }
    const alg = trimmed.slice(0, eqIndex).trim().toLowerCase();
    const b64 = trimmed.slice(eqIndex + 1).trim();
    if (alg !== "sha-256") {
      continue;
    }
    sha256Count += 1;
    if (sha256Count > 1 || !b64) {
      return false;
    }
    if (b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
      return false;
    }
    const providedRaw = Buffer.from(b64, "base64");
    if (providedRaw.length !== expectedRaw.length || providedRaw.toString("base64") !== b64) {
      return false;
    }
    matched = timingSafeEqual(providedRaw, expectedRaw);
  }
  return sha256Count === 1 && matched;
}

function isBase64Std(value: string): boolean {
  return value.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value);
}

/** Parses an HTTP `Signature` header (`keyId="..."`, `algorithm="..."`, `headers="..."`, `signature="..."`). */
export function parseHttpSignatureHeader(headerValue: string | undefined): ParsedHttpSignatureResult {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    return { ok: false, code: "missing_signature" };
  }
  let raw = headerValue.trim();
  if (raw.toLowerCase().startsWith("signature ")) {
    raw = raw.slice("signature ".length).trim();
  }
  if (!raw || raw.length > 8_192) {
    return { ok: false, code: "invalid_signature_header" };
  }

  const params = new Map<string, string>();
  let idx = 0;
  const len = raw.length;
  while (idx < len) {
    while (idx < len && (raw[idx] === " " || raw[idx] === "\t" || raw[idx] === ",")) {
      idx += 1;
    }
    if (idx >= len) {
      break;
    }
    const keyStart = idx;
    while (idx < len && raw[idx] !== "=" && raw[idx] !== ",") {
      idx += 1;
    }
    if (idx >= len || raw[idx] !== "=") {
      return { ok: false, code: "invalid_signature_header" };
    }
    const key = raw.slice(keyStart, idx).trim().toLowerCase();
    idx += 1; // skip '='
    if (!key || params.has(key)) {
      return { ok: false, code: "invalid_signature_header" };
    }

    let value = "";
    if (idx < len && raw[idx] === "\"") {
      idx += 1; // skip opening quote
      let closed = false;
      while (idx < len) {
        const ch = raw[idx];
        if (ch === "\\") {
          if (idx + 1 >= len) {
            return { ok: false, code: "invalid_signature_header" };
          }
          value += raw[idx + 1];
          idx += 2;
          continue;
        }
        if (ch === "\"") {
          idx += 1;
          closed = true;
          break;
        }
        value += ch;
        idx += 1;
      }
      if (!closed) {
        return { ok: false, code: "invalid_signature_header" };
      }
      while (idx < len && (raw[idx] === " " || raw[idx] === "\t")) {
        idx += 1;
      }
      if (idx < len && raw[idx] !== ",") {
        return { ok: false, code: "invalid_signature_header" };
      }
    } else {
      const valStart = idx;
      while (idx < len && raw[idx] !== ",") {
        idx += 1;
      }
      value = raw.slice(valStart, idx).trim();
    }
    params.set(key, value);
    if (idx < len && raw[idx] === ",") {
      idx += 1;
    }
  }

  const keyId = params.get("keyid") ?? "";
  const algorithm = (params.get("algorithm") ?? "rsa-sha256").toLowerCase();
  const rawHeaders = params.get("headers") ?? "";
  const signature = params.get("signature") ?? "";

  if (!keyId || !rawHeaders || !signature || !isBase64Std(signature)) {
    return { ok: false, code: "invalid_signature_header" };
  }

  const headers: string[] = [];
  for (const token of rawHeaders.trim().split(/\s+/)) {
    const lower = token.trim().toLowerCase();
    if (lower) {
      headers.push(lower);
    }
  }
  if (headers.length === 0) {
    return { ok: false, code: "invalid_signature_header" };
  }

  const signatureBytes = Buffer.from(signature, "base64");
  if (signatureBytes.length === 0) {
    return { ok: false, code: "invalid_signature_header" };
  }

  return {
    ok: true,
    code: "",
    parsed: {
      keyId,
      algorithm,
      headers,
      signature,
      signatureBytes,
    },
  };
}

/** Constructs the draft-cavage HTTP Signature canonical signing string for the requested header list. */
export function buildHttpSignatureSigningString(input: {
  method: string;
  url: string;
  headers: HeaderMap;
  signedHeaders: readonly string[];
}): string | null {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.url);
  } catch {
    return null;
  }
  const methodLower = input.method.trim().toLowerCase();
  if (!methodLower) {
    return null;
  }
  const target = `${parsedUrl.pathname}${parsedUrl.search}`;
  const lines: string[] = [];

  for (const rawName of input.signedHeaders) {
    const name = rawName.toLowerCase();
    if (name === "(request-target)") {
      lines.push(`(request-target): ${methodLower} ${target}`);
      continue;
    }
    if (name === "host") {
      const hostValue = getHeaderCaseInsensitive(input.headers, "host") || parsedUrl.host;
      if (!hostValue) {
        return null;
      }
      lines.push(`host: ${hostValue}`);
      continue;
    }
    const headerVal = getHeaderCaseInsensitive(input.headers, name);
    if (!headerVal) {
      return null;
    }
    lines.push(`${name}: ${headerVal}`);
  }
  return lines.join("\n");
}

function toPublicKeyObject(key: KeyObject | string): KeyObject | null {
  if (typeof key === "string") {
    try {
      const k = createPublicKey(key);
      return k.type === "public" ? k : null;
    } catch {
      return null;
    }
  }
  return key.type === "public" ? key : null;
}

function isValidRsaPublicKey(key: KeyObject): boolean {
  if (key.type !== "public" || key.asymmetricKeyType !== "rsa") {
    return false;
  }
  const details = key.asymmetricKeyDetails;
  const modulusLength = details?.modulusLength ?? 0;
  const publicExponent = details?.publicExponent ?? 0n;
  return modulusLength >= MIN_RSA_MODULUS_BITS && publicExponent >= 3n && (publicExponent & 1n) === 1n;
}

function isValidP256PublicKey(key: KeyObject): boolean {
  return (
    key.type === "public" &&
    key.asymmetricKeyType === "ec" &&
    key.asymmetricKeyDetails?.namedCurve === "prime256v1"
  );
}

function isValidEd25519PublicKey(key: KeyObject): boolean {
  return key.type === "public" && key.asymmetricKeyType === "ed25519";
}

function toPrivateKeyObject(key: KeyObject | string): KeyObject | null {
  try {
    if (typeof key === "string") {
      return createPrivateKey(key);
    }
    if (key.type === "private") {
      return key;
    }
    return null;
  } catch {
    return null;
  }
}

function signSigningString(
  signingString: string,
  privateKey: KeyObject | string,
  algorithm: ActivityPubSignatureAlgorithm,
): Buffer {
  const data = Buffer.from(signingString, "utf8");
  const priv = toPrivateKeyObject(privateKey);
  if (!priv) {
    throw new TypeError("Invalid signing key");
  }
  const pub = createPublicKey(priv);

  if (algorithm === "rsa-sha256") {
    if (!isValidRsaPublicKey(pub)) {
      throw new TypeError("rsa-sha256 requires an RSA key of at least 2048 bits");
    }
    return sign("sha256", data, { key: priv, padding: constants.RSA_PKCS1_PADDING });
  }
  if (algorithm === "ecdsa-p256-sha256") {
    if (!isValidP256PublicKey(pub)) {
      throw new TypeError("ecdsa-p256-sha256 requires an EC P-256 key");
    }
    return sign("sha256", data, { key: priv });
  }
  if (algorithm === "hs2019") {
    if (isValidEd25519PublicKey(pub)) {
      return sign(null, data, priv);
    }
    if (isValidP256PublicKey(pub)) {
      return sign("sha256", data, { key: priv });
    }
    if (isValidRsaPublicKey(pub)) {
      return sign("sha256", data, { key: priv, padding: constants.RSA_PKCS1_PADDING });
    }
    throw new TypeError("hs2019 requires an RSA (>= 2048-bit), EC P-256, or Ed25519 key");
  }
  throw new TypeError(`Unsupported ActivityPub signature algorithm: ${algorithm}`);
}

function verifySigningString(
  signingString: string,
  signatureBytes: Buffer,
  publicKey: KeyObject,
  algorithm: string,
): boolean {
  const data = Buffer.from(signingString, "utf8");
  try {
    if (algorithm === "rsa-sha256") {
      if (!isValidRsaPublicKey(publicKey)) {
        return false;
      }
      return verify("sha256", data, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, signatureBytes);
    }
    if (algorithm === "ecdsa-p256-sha256") {
      if (!isValidP256PublicKey(publicKey)) {
        return false;
      }
      if (verify("sha256", data, { key: publicKey }, signatureBytes)) {
        return true;
      }
      if (signatureBytes.length === 64) {
        return verify("sha256", data, { key: publicKey, dsaEncoding: "ieee-p1363" }, signatureBytes);
      }
      return false;
    }
    if (algorithm === "hs2019") {
      if (isValidEd25519PublicKey(publicKey)) {
        return verify(null, data, publicKey, signatureBytes);
      }
      if (isValidP256PublicKey(publicKey)) {
        if (verify("sha256", data, { key: publicKey }, signatureBytes)) {
          return true;
        }
        if (signatureBytes.length === 64) {
          return verify("sha256", data, { key: publicKey, dsaEncoding: "ieee-p1363" }, signatureBytes);
        }
        return false;
      }
      if (isValidRsaPublicKey(publicKey)) {
        return verify("sha256", data, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, signatureBytes);
      }
      return false;
    }
    return false;
  } catch {
    return false;
  }
}

function inferAlgorithmFromKey(key: KeyObject | string): ActivityPubSignatureAlgorithm {
  const priv = toPrivateKeyObject(key);
  if (!priv) {
    throw new TypeError("Invalid signing key");
  }
  const pub = createPublicKey(priv);
  if (isValidRsaPublicKey(pub)) {
    return "rsa-sha256";
  }
  if (isValidP256PublicKey(pub)) {
    return "ecdsa-p256-sha256";
  }
  if (isValidEd25519PublicKey(pub)) {
    return "hs2019";
  }
  throw new TypeError("Unsupported key type for ActivityPub HTTP Signature");
}

/** Signs an outbound ActivityPub S2S HTTP request with `Host`, `Date`, `Digest`, and `Signature`. */
export function signActivityPubRequest(input: SignActivityPubRequestInput): SignedActivityPubHeaders {
  const parsedUrl = new URL(input.url);
  const dateHeader =
    input.date === undefined
      ? new Date().toUTCString()
      : typeof input.date === "string"
        ? input.date
        : input.date.toUTCString();
  const digest = computeHttpDigest(input.body);
  const algorithm = input.algorithm ?? inferAlgorithmFromKey(input.privateKey);
  const headerMap: HeaderMap = {
    host: parsedUrl.host,
    date: dateHeader,
    digest,
  };
  const signedHeaders: string[] = [...REQUIRED_SIGNED_HEADERS];
  if (input.extraHeaders) {
    for (const k of Object.keys(input.extraHeaders)) {
      const lower = k.toLowerCase();
      const val = input.extraHeaders[k];
      if (val !== undefined && lower !== "signature") {
        headerMap[lower] = val;
        if (!signedHeaders.includes(lower)) {
          signedHeaders.push(lower);
        }
      }
    }
  }

  const signingString = buildHttpSignatureSigningString({
    method: input.method,
    url: input.url,
    headers: headerMap,
    signedHeaders,
  });
  if (!signingString) {
    throw new TypeError("Unable to construct HTTP Signature signing string");
  }
  const sigBytes = signSigningString(signingString, input.privateKey, algorithm);
  const sigB64 = sigBytes.toString("base64");
  const signatureHeader =
    `keyId="${input.keyId}",algorithm="${algorithm}",headers="${signedHeaders.join(" ")}",signature="${sigB64}"`;

  return {
    host: parsedUrl.host,
    date: dateHeader,
    digest,
    signature: signatureHeader,
    "content-type": ACTIVITY_JSON_MEDIA_TYPE,
    accept: ACTIVITY_JSON_MEDIA_TYPE,
  };
}

/**
 * Verifies an inbound ActivityPub S2S HTTP request fail-closed:
 * - Enforces bounded body size (`<= 32 KB` default).
 * - Enforces `Date` header within `<= 300s` skew.
 * - Enforces constant-time `Digest: SHA-256` match.
 * - Enforces required signed headers: `(request-target)`, `host`, `date`, `digest`.
 * - Enforces `rsa-sha256` (RSA >= 2048), `ecdsa-p256-sha256`, or `hs2019` (RSA >= 2048 / P-256 / Ed25519).
 * - Enforces same-host `keyId` === resolved Actor host (`publicKey.owner === actor.id`).
 * - Consumes a single-use replay key in `replayStore` if provided.
 */
export async function verifyActivityPubRequest(
  input: VerifyActivityPubRequestInput,
): Promise<VerifyActivityPubRequestResult> {
  const maxBodyBytes = input.maxBodyBytes ?? MAX_INBOX_BODY_BYTES;
  const maxSkewSeconds = input.maxSkewSeconds ?? MAX_HTTP_SIGNATURE_SKEW_SEC;
  const nowMs = input.nowMs ?? Date.now();
  const allowLocal = input.allowInsecureLocalhost === true;

  const rawBytes = Buffer.isBuffer(input.rawBody) ? input.rawBody : Buffer.from(input.rawBody, "utf8");
  if (rawBytes.byteLength > maxBodyBytes) {
    return { ok: false, code: "payload_too_large", detail: "Request body exceeds maximum byte limit" };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.url);
  } catch {
    return { ok: false, code: "invalid_url", detail: "Target request URL is invalid" };
  }

  const hostHeader = getHeaderCaseInsensitive(input.headers, "host");
  if (!hostHeader || hostHeader.toLowerCase() !== parsedUrl.host.toLowerCase()) {
    return { ok: false, code: "host_mismatch", detail: "Host header does not match target URL host" };
  }

  const dateHeader = getHeaderCaseInsensitive(input.headers, "date");
  if (!dateHeader) {
    return { ok: false, code: "missing_date", detail: "Date header is required" };
  }
  const dateMs = Date.parse(dateHeader);
  if (!Number.isFinite(dateMs)) {
    return { ok: false, code: "invalid_date", detail: "Date header is not a valid HTTP-date" };
  }
  if (Math.abs(nowMs - dateMs) > maxSkewSeconds * 1_000) {
    return { ok: false, code: "stale_date", detail: "Date header exceeds allowed clock skew" };
  }

  const digestHeader = getHeaderCaseInsensitive(input.headers, "digest");
  if (!digestHeader) {
    return { ok: false, code: "missing_digest", detail: "Digest header is required" };
  }
  if (!verifyHttpDigest(digestHeader, rawBytes)) {
    return { ok: false, code: "digest_mismatch", detail: "SHA-256 Digest does not match raw body" };
  }

  const sigHeader = getHeaderCaseInsensitive(input.headers, "signature");
  const parsedSig = parseHttpSignatureHeader(sigHeader);
  if (!parsedSig.ok || !parsedSig.parsed) {
    return { ok: false, code: parsedSig.code || "invalid_signature_header" };
  }
  const sig = parsedSig.parsed;

  if (sig.algorithm !== "rsa-sha256" && sig.algorithm !== "ecdsa-p256-sha256" && sig.algorithm !== "hs2019") {
    return { ok: false, code: "unsupported_algorithm", detail: `Unsupported algorithm: ${sig.algorithm}` };
  }

  const signedSet = new Set<string>();
  for (const h of sig.headers) {
    if (signedSet.has(h)) {
      return { ok: false, code: "duplicate_signed_header", detail: `Duplicate signed header: ${h}` };
    }
    signedSet.add(h);
  }
  for (const required of REQUIRED_SIGNED_HEADERS) {
    if (!signedSet.has(required)) {
      return {
        ok: false,
        code: "missing_required_header",
        detail: `Required header "${required}" must be covered by Signature`,
      };
    }
  }

  const normalizedKeyId = normalizeHttpsUrl(sig.keyId, allowLocal);
  if (!normalizedKeyId) {
    return { ok: false, code: "invalid_key_id", detail: "keyId must be a valid public HTTPS URL" };
  }
  const keyHost = new URL(normalizedKeyId).host.toLowerCase();

  const signingString = buildHttpSignatureSigningString({
    method: input.method,
    url: input.url,
    headers: input.headers,
    signedHeaders: sig.headers,
  });
  if (!signingString) {
    return { ok: false, code: "invalid_signing_string" };
  }

  const resolved = await input.resolveKey(sig.keyId);
  if (!resolved.ok || !resolved.publicKey) {
    return { ok: false, code: resolved.code || "unknown_key" };
  }

  const actorId = resolved.actorId ?? resolved.owner ?? "";
  const normalizedActorId = normalizeHttpsUrl(actorId, allowLocal);
  if (!normalizedActorId) {
    return { ok: false, code: "invalid_actor_id", detail: "Resolved actorId must be a valid public HTTPS URL" };
  }
  if (resolved.owner) {
    const normalizedOwner = normalizeHttpsUrl(resolved.owner, allowLocal);
    if (!normalizedOwner || normalizedOwner !== normalizedActorId) {
      return { ok: false, code: "owner_mismatch", detail: "publicKey.owner does not match actor.id" };
    }
  }
  const actorHost = new URL(normalizedActorId).host.toLowerCase();
  if (keyHost !== actorHost) {
    return { ok: false, code: "key_host_mismatch", detail: "keyId host must match Actor host" };
  }

  const publicKey = toPublicKeyObject(resolved.publicKey);
  if (!publicKey) {
    return { ok: false, code: "invalid_public_key" };
  }
  if (typeof resolved.publicKey === "string" && resolved.publicKey.includes("PRIVATE KEY")) {
    return { ok: false, code: "invalid_public_key" };
  }

  if (!verifySigningString(signingString, sig.signatureBytes, publicKey, sig.algorithm)) {
    return { ok: false, code: "invalid_signature", detail: "Cryptographic HTTP Signature verification failed" };
  }

  if (input.replayStore) {
    const replayHash = createHash("sha256")
      .update(`${sig.keyId}\n${signingString}\n${sig.signature}`, "utf8")
      .digest("base64url");
    const expiresAtMs = dateMs + maxSkewSeconds * 1_000 + 1_000;
    const accepted = input.replayStore.consume(`ap:${actorHost}:${replayHash}`, expiresAtMs, nowMs);
    if (!accepted) {
      return { ok: false, code: "replayed_request", detail: "HTTP Signature has already been consumed" };
    }
  }

  return {
    ok: true,
    code: "",
    keyId: sig.keyId,
    actorId: normalizedActorId,
    algorithm: sig.algorithm,
    signedHeaders: sig.headers,
    dateMs,
  };
}

function decodeHtmlEntity(entity: string): string {
  const lower = entity.toLowerCase();
  if (lower === "&amp;") return "&";
  if (lower === "&lt;") return "<";
  if (lower === "&gt;") return ">";
  if (lower === "&quot;") return "\"";
  if (lower === "&#39;" || lower === "&apos;") return "'";
  if (lower === "&nbsp;") return " ";
  if (lower.startsWith("&#x")) {
    const codePoint = Number.parseInt(lower.slice(3, -1), 16);
    if (Number.isInteger(codePoint) && codePoint > 0 && codePoint <= 0x10ffff) {
      return String.fromCodePoint(codePoint);
    }
  } else if (lower.startsWith("&#")) {
    const codePoint = Number.parseInt(lower.slice(2, -1), 10);
    if (Number.isInteger(codePoint) && codePoint > 0 && codePoint <= 0x10ffff) {
      return String.fromCodePoint(codePoint);
    }
  }
  return entity;
}

/**
 * Converts ActivityPub HTML `Note.content` to plain text by stripping markup tags and decoding
 * standard HTML entities. Zero-Guard: never censors, redacts, or rewrites user prose.
 */
export function htmlToPlainText(html: string): string {
  if (typeof html !== "string" || !html) {
    return "";
  }
  const withBreaks = html
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|blockquote|h[1-6]|tr)>/gi, "\n");
  const stripped = withBreaks.replace(/<[^>]*>/g, "");
  const decoded = stripped.replace(/&(?:#x[0-9a-fA-F]+|#\d+|[A-Za-z]+);/g, decodeHtmlEntity);
  const normalizedLines: string[] = [];
  for (const line of decoded.replace(/\r\n?/g, "\n").split("\n")) {
    normalizedLines.push(line.replace(/[ \t]+/g, " ").trim());
  }
  return normalizedLines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function extractActorString(value: unknown): string {
  if (typeof value === "string") {
    return value.trim();
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const id = (value as JsonObject).id;
    if (typeof id === "string") {
      return id.trim();
    }
  }
  return "";
}

/**
 * Parses and validates an ActivityPub §7 S2S inbox activity (`Create(Note)`, `Delete`, `Undo`, `Follow`).
 * Enforces `activity.actor === expectedActorId` (and `object.attributedTo === actor` when present on `Create(Note)`).
 */
export function parseInboxActivity(input: ParseInboxActivityInput): ParsedInboxActivity {
  const maxTextChars = input.maxTextChars ?? MAX_NOTE_TEXT_CHARS;
  let obj: unknown = input.body;
  if (typeof obj === "string") {
    try {
      obj = JSON.parse(obj);
    } catch {
      return { ok: false, code: "invalid_json", detail: "Inbox body is not valid JSON" };
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, code: "invalid_activity", detail: "Inbox body must be a JSON object" };
  }
  const rec = obj as JsonObject;
  const id = typeof rec.id === "string" ? rec.id.trim() : "";
  const rawType = typeof rec.type === "string" ? rec.type.trim() : "";
  const actor = extractActorString(rec.actor);

  if (!id || !actor) {
    return { ok: false, code: "invalid_activity", detail: "Activity requires string id and actor" };
  }
  if (input.expectedActorId && actor !== input.expectedActorId) {
    return {
      ok: false,
      code: "actor_mismatch",
      detail: "Activity actor does not match authenticated HTTP Signature actor",
    };
  }

  if (rawType === "Create") {
    if (!rec.object || typeof rec.object !== "object" || Array.isArray(rec.object)) {
      return { ok: false, code: "invalid_object", detail: "Create activity requires an object" };
    }
    const note = rec.object as JsonObject;
    const objectType = typeof note.type === "string" ? note.type.trim() : "";
    if (objectType !== "Note") {
      return { ok: false, code: "unsupported_object_type", detail: `Unsupported Create object type: ${objectType}` };
    }
    const attributedTo = extractActorString(note.attributedTo);
    if (attributedTo && attributedTo !== actor) {
      return {
        ok: false,
        code: "actor_mismatch",
        detail: "Note.attributedTo does not match activity actor",
      };
    }
    const contentHtml = typeof note.content === "string" ? note.content : "";
    const text = htmlToPlainText(contentHtml);
    if (!text) {
      return { ok: false, code: "empty_note", detail: "Note content contains no text" };
    }
    if (text.length > maxTextChars) {
      return { ok: false, code: "text_too_long", detail: `Note text exceeds ${maxTextChars} characters` };
    }
    const objectId = typeof note.id === "string" ? note.id.trim() : "";
    const inReplyTo = typeof note.inReplyTo === "string" ? note.inReplyTo.trim() : undefined;
    const published =
      typeof note.published === "string"
        ? note.published
        : typeof rec.published === "string"
          ? rec.published
          : undefined;
    return {
      ok: true,
      code: "",
      id,
      type: "Create",
      actor,
      objectId: objectId || undefined,
      objectType: "Note",
      inReplyTo,
      text,
      contentHtml,
      published,
      raw: rec,
    };
  }

  if (rawType === "Delete") {
    const objectId =
      typeof rec.object === "string"
        ? rec.object.trim()
        : rec.object && typeof rec.object === "object" && !Array.isArray(rec.object)
          ? String((rec.object as JsonObject).id ?? "").trim()
          : "";
    if (!objectId) {
      return { ok: false, code: "invalid_object", detail: "Delete activity requires an object id" };
    }
    return {
      ok: true,
      code: "",
      id,
      type: "Delete",
      actor,
      objectId,
      raw: rec,
    };
  }

  if (rawType === "Undo") {
    if (!rec.object) {
      return { ok: false, code: "invalid_object", detail: "Undo activity requires an object" };
    }
    let objectId = "";
    let objectType = "";
    if (typeof rec.object === "string") {
      objectId = rec.object.trim();
    } else if (typeof rec.object === "object" && !Array.isArray(rec.object)) {
      const inner = rec.object as JsonObject;
      objectId = typeof inner.id === "string" ? inner.id.trim() : "";
      objectType = typeof inner.type === "string" ? inner.type.trim() : "";
      const innerActor = extractActorString(inner.actor);
      if (innerActor && innerActor !== actor) {
        return { ok: false, code: "actor_mismatch", detail: "Undo inner actor does not match activity actor" };
      }
    }
    if (!objectId && !objectType) {
      return { ok: false, code: "invalid_object", detail: "Undo object requires id or type" };
    }
    return {
      ok: true,
      code: "",
      id,
      type: "Undo",
      actor,
      objectId: objectId || undefined,
      objectType: objectType || undefined,
      raw: rec,
    };
  }

  if (rawType === "Follow") {
    const target = extractActorString(rec.object);
    if (!target) {
      return { ok: false, code: "invalid_object", detail: "Follow activity requires a target actor" };
    }
    return {
      ok: true,
      code: "",
      id,
      type: "Follow",
      actor,
      target,
      objectId: target,
      raw: rec,
    };
  }

  return {
    ok: false,
    code: "unsupported_activity_type",
    detail: `Unsupported activity type: ${rawType || "(missing)"}`,
  };
}

/**
 * Builds a direct-only ActivityPub `Create(Note)` reply addressed strictly to `[recipientActorId]`.
 * Never sets `as:Public`, `cc`, or `bto` so approved human replies stay private between peers.
 */
export function buildDirectNoteReply(input: BuildDirectNoteReplyInput): ActivityPubCreateNoteActivity {
  const allowLocal = input.allowInsecureLocalhost === true;
  const actorId = normalizeHttpsUrl(input.actorId, allowLocal);
  if (!actorId) {
    throw new TypeError(`Invalid actorId URL: ${input.actorId}`);
  }
  const rawRecipient = input.recipientActorId.trim();
  if (
    rawRecipient === ACTIVITYSTREAMS_PUBLIC ||
    rawRecipient === "as:Public" ||
    rawRecipient === "Public" ||
    rawRecipient.toLowerCase() === ACTIVITYSTREAMS_PUBLIC.toLowerCase()
  ) {
    throw new TypeError(`Direct reply cannot target public collection: ${input.recipientActorId}`);
  }
  const recipient = normalizeHttpsUrl(rawRecipient, allowLocal);
  if (!recipient || recipient === "https://www.w3.org/ns/activitystreams") {
    throw new TypeError(`Invalid direct recipientActorId URL: ${input.recipientActorId}`);
  }
  const text = input.text.trim();
  if (!text) {
    throw new TypeError("Reply text must not be empty");
  }
  if (text.length > MAX_NOTE_TEXT_CHARS) {
    throw new RangeError(`Reply text exceeds ${MAX_NOTE_TEXT_CHARS} characters`);
  }

  const published =
    input.published === undefined
      ? new Date().toISOString()
      : typeof input.published === "string"
        ? input.published
        : input.published.toISOString();

  const idSuffix = randomId(12);
  const basePrefix = (input.baseUrl ?? actorId).replace(/\/+$/, "");
  const activityId = input.activityId ?? `${basePrefix}/activities/${idSuffix}`;
  const noteId = input.noteId ?? `${basePrefix}/notes/${idSuffix}`;
  const contentHtml = `<p>${escapeHtml(text).replace(/\r\n?/g, "\n").replace(/\n/g, "<br/>")}</p>`;

  const note: ActivityPubNoteObject = {
    id: noteId,
    type: "Note",
    attributedTo: actorId,
    to: [recipient],
    published,
    mediaType: "text/html",
    content: contentHtml,
  };
  if (input.inReplyTo) {
    note.inReplyTo = input.inReplyTo;
  }

  return {
    "@context": ACTIVITYSTREAMS_CONTEXT,
    id: activityId,
    type: "Create",
    actor: actorId,
    published,
    to: [recipient],
    object: note,
  };
}
