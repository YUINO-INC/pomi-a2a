/**
 * Inbound A2A v1.0 & v0.3 Agent Card signing (A2A 8.4 + RFC 8785 JCS),
 * single-use ES256 request JWT minting/verification, and JSON-RPC 2.0 client.
 * Wire-compatible with Pomi `server/src/a2a/inbound/{card,sender,wire}.ts`.
 * Written in flat, interface-based Go style for straightforward Go portability.
 */
import type { KeyObject } from "node:crypto";
import { ERC8004_EXTENSION_URI, normalizeHttpsUrl, type Erc8004RegistrationRef } from "./erc8004.ts";
import { canonicalizeJson, pruneEmptyValues, type JsonObject } from "./jcs.ts";
import {
  importPublicEcJwk,
  parseCompactJws,
  randomId,
  signCompactJws,
  signDetachedJws,
  type ParsedJws,
  type PublishedEcJwk,
} from "./jws.ts";
import type { HttpFetch, JtiConsumer, ReplayProfile } from "./poppy.ts";

export const INBOUND_MAX_TOKEN_LIFE_SECONDS = 300;
export const INBOUND_MAX_CLOCK_SKEW_SECONDS = 60;
export const INBOUND_MAX_TEXT_CHARS = 4_000;

export interface AgentCardSignature {
  protected: string;
  signature: string;
  header?: JsonObject;
}

export interface AgentCardProvider {
  organization: string;
  url: string;
}

export interface AgentCardExtension {
  uri: string;
  description?: string;
  required?: boolean;
  params?: JsonObject;
}

export interface Erc8004ExtensionOptions {
  /** Omit the default `required: false` from the ERC-8004 extension. */
  omitRequired?: boolean;
}

export interface AgentCardInterface {
  url: string;
  protocolBinding: string;
  protocolVersion: string;
  tenant?: string;
}

export interface AgentCardCapabilities {
  streaming?: boolean;
  pushNotifications?: boolean;
  stateTransitionHistory?: boolean;
  extendedAgentCard?: boolean;
  extensions?: AgentCardExtension[];
  [key: string]: unknown;
}

export interface AgentCardSkill {
  id: string;
  name: string;
  description: string;
  tags?: string[];
  examples?: string[];
  inputModes?: string[];
  outputModes?: string[];
  securityRequirements?: JsonObject[];
}

export interface ExternalAgentCard {
  name: string;
  description: string;
  version: string;
  url?: string;
  provider?: AgentCardProvider;
  documentationUrl?: string;
  iconUrl?: string;
  protocolVersion?: string;
  preferredTransport?: string;
  supportedInterfaces?: AgentCardInterface[];
  additionalInterfaces?: AgentCardInterface[];
  capabilities?: AgentCardCapabilities;
  defaultInputModes?: string[];
  defaultOutputModes?: string[];
  skills?: AgentCardSkill[];
  securitySchemes?: JsonObject;
  securityRequirements?: JsonObject[];
  security?: JsonObject[];
  supportsAuthenticatedExtendedCard?: boolean;
  signatures?: AgentCardSignature[];
  [key: string]: unknown;
}

export interface SignedAgentCard extends ExternalAgentCard {
  signatures: AgentCardSignature[];
}

export interface SignAgentCardInput {
  privateKey: KeyObject;
  kid: string;
  jku: string;
  /** Optional detached JWS protected header type, e.g. "JOSE". */
  typ?: string;
  allowInsecureLocalhost?: boolean;
}

export interface JwksResponseDocument {
  keys: unknown[];
}

export interface JwksLoader {
  (jku: string): Promise<JwksResponseDocument | null> | JwksResponseDocument | null;
}

export interface VerifySignedAgentCardInput {
  card: unknown;
  cardUrl: string;
  resolveJwks: JwksLoader;
  allowInsecureLocalhost?: boolean;
}

export interface CardVerificationResult {
  ok: boolean;
  code: string;
  cardUrl: string;
  name: string;
  jku: string;
  keys: Map<string, KeyObject>;
  registrations: Erc8004RegistrationRef[];
}

export interface MintInboundTokenInput {
  cardUrl: string;
  targetUrl: string;
  privateKey: KeyObject;
  kid: string;
  /** Optional JWT protected header type, e.g. "JWT". */
  typ?: string;
  ttlSeconds?: number;
  nowMs?: number;
  jti?: string;
}

export interface VerifyInboundTokenInput {
  authorization: string | undefined;
  targetUrl: string;
  expectedIssuer: string;
  keys: ReadonlyMap<string, KeyObject>;
  consumeJti?: JtiConsumer;
  replayProfile?: ReplayProfile;
  nowMs?: number;
}

export interface RequestTokenVerification {
  ok: boolean;
  code?: string;
  issuer?: string;
  audience?: string;
  jti?: string;
  issuedAt?: number;
  expiresAt?: number;
}

export interface InboundTaskStatus {
  state: string;
  timestamp: string;
}

export interface InboundTaskPart {
  kind?: string;
  text: string;
}

export interface InboundTaskArtifact {
  artifactId: string;
  parts: InboundTaskPart[];
}

export interface InboundTaskObject {
  kind?: string;
  id: string;
  contextId: string;
  status: InboundTaskStatus;
  artifacts?: InboundTaskArtifact[];
}

export interface InboundSendResultPayload {
  task?: InboundTaskObject;
  kind?: string;
  id?: string;
  contextId?: string;
  status?: InboundTaskStatus;
  artifacts?: InboundTaskArtifact[];
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSendResponse {
  jsonrpc: string;
  id: string | number | null;
  result?: InboundSendResultPayload;
  error?: JsonRpcErrorObject;
}

export interface JsonRpcTaskResponse {
  jsonrpc: string;
  id: string | number | null;
  result?: InboundTaskObject;
  error?: JsonRpcErrorObject;
}

export interface InboundSendHttpResult {
  status: number;
  body: JsonRpcSendResponse;
}

export interface InboundTaskHttpResult {
  status: number;
  body: JsonRpcTaskResponse;
}

export interface InboundClientOptions {
  cardUrl: string;
  privateKey: KeyObject;
  kid: string;
  version?: string;
  /** v1.0 SendMessage role; defaults to "user" and is ignored for v0.3. */
  messageRole?: "user" | "ROLE_USER";
  /** Optional protected header type on every request JWT (v1.0 and v0.3). */
  jwtTyp?: string;
  fetchFn?: HttpFetch;
}

export interface InboundSendMessageInput {
  targetUrl: string;
  text: string;
  messageId?: string;
  taskId?: string;
  contextId?: string;
  tenant?: string;
  requestId?: string | number;
}

export interface InboundTaskQueryInput {
  targetUrl: string;
  taskId: string;
  tenant?: string;
  requestId?: string | number;
}

export interface PomiInboundClient {
  sendMessage(input: InboundSendMessageInput): Promise<InboundSendHttpResult>;
  getTask(input: InboundTaskQueryInput): Promise<InboundTaskHttpResult>;
  cancelTask(input: InboundTaskQueryInput): Promise<InboundTaskHttpResult>;
}

export interface PublishedJwksDocument {
  keys: PublishedEcJwk[];
}

const MAX_CARD_CLONE_DEPTH = 64;

function isUnsafeObjectKey(key: string): boolean {
  return key === "__proto__" || key === "constructor" || key === "prototype";
}

function cloneCardValue(value: unknown, depth: number): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (depth > MAX_CARD_CLONE_DEPTH) {
    throw new RangeError("Agent Card nesting depth exceeds limit");
  }
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i++) {
      out.push(cloneCardValue(value[i], depth + 1));
    }
    return out;
  }
  const src = value as JsonObject;
  const out: JsonObject = {};
  for (const key of Object.keys(src)) {
    if (isUnsafeObjectKey(key)) {
      continue;
    }
    const prop = src[key];
    if (prop !== undefined) {
      out[key] = cloneCardValue(prop, depth + 1);
    }
  }
  return out;
}

function copyUnsignedCard(card: ExternalAgentCard): ExternalAgentCard {
  const copy: JsonObject = {};
  for (const key of Object.keys(card)) {
    if (key === "signatures" || isUnsafeObjectKey(key)) {
      continue;
    }
    const prop = card[key];
    if (prop !== undefined) {
      copy[key] = cloneCardValue(prop, 1);
    }
  }
  return copy as ExternalAgentCard;
}

/** Attaches an ERC-8004 registration extension to an Agent Card before signing. */
export function withErc8004Extension(
  card: ExternalAgentCard,
  registrations: readonly Erc8004RegistrationRef[],
  options?: Erc8004ExtensionOptions,
): ExternalAgentCard {
  const next = copyUnsignedCard(card);
  const prevCaps =
    next.capabilities && typeof next.capabilities === "object" && !Array.isArray(next.capabilities)
      ? next.capabilities
      : undefined;
  const prevExtensions = Array.isArray(prevCaps?.extensions) ? prevCaps.extensions : [];
  const extensions: AgentCardExtension[] = [];
  for (const ext of prevExtensions) {
    if (ext && typeof ext === "object" && ext.uri !== ERC8004_EXTENSION_URI) {
      extensions.push(ext);
    }
  }
  const normalizedRegs: Erc8004RegistrationRef[] = [];
  for (const r of registrations) {
    normalizedRegs.push({
      agentId: r.agentId,
      agentRegistry: r.agentRegistry.toLowerCase(),
    });
  }
  const extension: AgentCardExtension = { uri: ERC8004_EXTENSION_URI };
  if (options?.omitRequired !== true) {
    extension.required = false;
  }
  extension.params = { registrations: normalizedRegs };
  extensions.push(extension);

  const nextCapabilities: AgentCardCapabilities = {};
  if (prevCaps) {
    for (const key of Object.keys(prevCaps)) {
      if (!isUnsafeObjectKey(key) && prevCaps[key] !== undefined) {
        nextCapabilities[key] = prevCaps[key];
      }
    }
  }
  nextCapabilities.extensions = extensions;
  next.capabilities = nextCapabilities;
  return next;
}

function addProtectedTyp(header: JsonObject, typ: unknown): void {
  if (typ === undefined) {
    return;
  }
  if (typeof typ !== "string" || typ.length === 0) {
    throw new TypeError("typ must be a non-empty string");
  }
  header.typ = typ;
}

/** Signs an Agent Card per A2A 8.4 using RFC 8785 canonical JSON and detached ES256 JWS. */
export function signAgentCard(card: ExternalAgentCard, input: SignAgentCardInput): SignedAgentCard {
  const normalizedJku = normalizeHttpsUrl(input.jku, input.allowInsecureLocalhost === true);
  if (!normalizedJku) {
    throw new TypeError(`jku must be an HTTPS URL: ${input.jku}`);
  }
  const header: JsonObject = { kid: input.kid, jku: normalizedJku };
  addProtectedTyp(header, input.typ);
  const unsigned = copyUnsignedCard(card);
  const canonicalPayload = canonicalizeJson(unsigned);
  const signature = signDetachedJws(header, canonicalPayload, input.privateKey);
  return {
    ...unsigned,
    signatures: [signature],
  };
}

function extractRegistrations(card: JsonObject): Erc8004RegistrationRef[] {
  const out: Erc8004RegistrationRef[] = [];
  const caps = card.capabilities && typeof card.capabilities === "object" ? (card.capabilities as JsonObject) : null;
  if (!caps || !Array.isArray(caps.extensions)) {
    return out;
  }
  let foundParams: JsonObject | null = null;
  for (const item of caps.extensions) {
    if (item && typeof item === "object" && !Array.isArray(item)) {
      const rec = item as JsonObject;
      if (rec.uri === ERC8004_EXTENSION_URI && rec.params && typeof rec.params === "object" && !Array.isArray(rec.params)) {
        foundParams = rec.params as JsonObject;
        break;
      }
    }
  }
  if (!foundParams || !Array.isArray(foundParams.registrations)) {
    return out;
  }
  for (const item of foundParams.registrations) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      continue;
    }
    const r = item as JsonObject;
    const agentId = String(r.agentId ?? "");
    const agentRegistry = String(r.agentRegistry ?? "").toLowerCase();
    if (agentId.length > 0 && agentRegistry.length > 0) {
      out.push({ agentId, agentRegistry });
    }
  }
  return out;
}

function failCardVerification(code: string): CardVerificationResult {
  return {
    ok: false,
    code,
    cardUrl: "",
    name: "",
    jku: "",
    keys: new Map<string, KeyObject>(),
    registrations: [],
  };
}

/** Verifies an A2A 8.4 signed Agent Card, enforcing exact `jku` same-host binding. */
export async function verifySignedAgentCard(input: VerifySignedAgentCardInput): Promise<CardVerificationResult> {
  const allowLocal = input.allowInsecureLocalhost === true;
  const normalizedCardUrl = normalizeHttpsUrl(input.cardUrl, allowLocal);
  if (!normalizedCardUrl || !input.card || typeof input.card !== "object" || Array.isArray(input.card)) {
    return failCardVerification("invalid_card");
  }
  const cardObj = input.card as JsonObject;
  const rawSigs = Array.isArray(cardObj.signatures) ? cardObj.signatures : [];
  const sigCount = rawSigs.length < 5 ? rawSigs.length : 5;
  if (sigCount === 0) {
    return failCardVerification("invalid_signature");
  }

  const unsigned: JsonObject = {};
  for (const k of Object.keys(cardObj)) {
    if (k !== "signatures" && !isUnsafeObjectKey(k)) {
      unsigned[k] = cardObj[k];
    }
  }
  const candidatePayloads: string[] = [
    Buffer.from(canonicalizeJson(unsigned), "utf8").toString("base64url"),
    Buffer.from(canonicalizeJson(pruneEmptyValues(unsigned)), "utf8").toString("base64url"),
  ];
  const cardHost = new URL(normalizedCardUrl).host;

  let loadedJku: string | null = null;
  let loadedKeys = new Map<string, KeyObject>();
  let lastError = "invalid_signature";

  for (let i = 0; i < sigCount; i++) {
    const rawSig = rawSigs[i];
    if (!rawSig || typeof rawSig !== "object" || Array.isArray(rawSig)) {
      continue;
    }
    const sigRec = rawSig as JsonObject;
    const prot = sigRec.protected;
    const signature = sigRec.signature;
    if (typeof prot !== "string" || typeof signature !== "string") {
      continue;
    }

    const parsedForms: ParsedJws[] = [];
    for (const payload of candidatePayloads) {
      const parsed = parseCompactJws(`${prot}.${payload}.${signature}`);
      if (parsed !== null) {
        parsedForms.push(parsed);
      }
    }
    const first = parsedForms[0];
    if (!first) {
      continue;
    }

    const rawJku = typeof first.header.jku === "string" ? first.header.jku : "";
    const normalizedJku = normalizeHttpsUrl(rawJku, allowLocal);
    if (!normalizedJku) {
      lastError = "invalid_jku";
      continue;
    }
    if (new URL(normalizedJku).host !== cardHost) {
      lastError = "host_mismatch";
      continue;
    }

    if (loadedJku === null) {
      const doc = await input.resolveJwks(normalizedJku);
      loadedJku = normalizedJku;
      loadedKeys = new Map<string, KeyObject>();
      if (doc && Array.isArray(doc.keys)) {
        const keyLimit = doc.keys.length < 20 ? doc.keys.length : 20;
        for (let k = 0; k < keyLimit; k++) {
          const imported = importPublicEcJwk(doc.keys[k]);
          if (imported) {
            loadedKeys.set(imported.kid, imported.key);
          }
        }
      }
    }
    if (loadedJku !== normalizedJku) {
      continue;
    }

    const key = loadedKeys.get(first.header.kid);
    if (!key) {
      lastError = "unknown_key";
      continue;
    }

    let verified = false;
    for (const form of parsedForms) {
      if (form.verify(key)) {
        verified = true;
        break;
      }
    }
    if (verified) {
      return {
        ok: true,
        code: "",
        cardUrl: normalizedCardUrl,
        name: typeof cardObj.name === "string" ? cardObj.name : "",
        jku: normalizedJku,
        keys: loadedKeys,
        registrations: extractRegistrations(cardObj),
      };
    }
    lastError = "invalid_signature";
  }

  return failCardVerification(lastError);
}

/** Mints a single-use ES256 Bearer JWT (`exp - iat <= 300s`) for an inbound A2A request to Pomi. */
export function mintInboundRequestToken(input: MintInboundTokenInput): string {
  const header: JsonObject = { kid: input.kid };
  addProtectedTyp(header, input.typ);
  const rawTtl = Math.trunc(input.ttlSeconds ?? 120);
  const lowBounded = rawTtl < 1 ? 1 : rawTtl;
  const ttl = lowBounded > INBOUND_MAX_TOKEN_LIFE_SECONDS ? INBOUND_MAX_TOKEN_LIFE_SECONDS : lowBounded;
  const iat = Math.floor((input.nowMs ?? Date.now()) / 1_000);
  const exp = iat + ttl;
  return signCompactJws(
    header,
    {
      iss: input.cardUrl,
      aud: input.targetUrl,
      htu: input.targetUrl,
      htm: "POST",
      iat,
      exp,
      jti: input.jti ?? randomId(),
    },
    input.privateKey,
  );
}

function splitBearerHeader(authorization: string | undefined): { scheme: string; token: string } {
  const trimmed = (authorization ?? "").trim();
  if (!trimmed) {
    return { scheme: "", token: "" };
  }
  let splitAt = -1;
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c === 32 || c === 9) {
      splitAt = i;
      break;
    }
  }
  if (splitAt < 0) {
    return { scheme: trimmed, token: "" };
  }
  const scheme = trimmed.slice(0, splitAt);
  const token = trimmed.slice(splitAt + 1).trim();
  return { scheme, token };
}

/** Verifies a single-use ES256 Bearer JWT against the sender's verified card keys. */
export async function verifyInboundRequestToken(input: VerifyInboundTokenInput): Promise<RequestTokenVerification> {
  const parsedAuth = splitBearerHeader(input.authorization);
  if (parsedAuth.scheme.toLowerCase() !== "bearer" || !parsedAuth.token || parsedAuth.token.length > 4_096) {
    return { ok: false, code: "unsigned" };
  }
  const signed = parseCompactJws(parsedAuth.token);
  if (!signed || !signed.payload) {
    return { ok: false, code: "unsigned" };
  }

  const iss = signed.payload.iss;
  const aud = signed.payload.aud;
  const htm = signed.payload.htm;
  const htu = signed.payload.htu;
  const iat = signed.payload.iat;
  const exp = signed.payload.exp;
  const jti = signed.payload.jti;
  if (typeof iss !== "string" || typeof jti !== "string" || !jti || jti.length > 200) {
    return { ok: false, code: "unsigned" };
  }
  if (iss !== input.expectedIssuer || aud !== input.targetUrl || htu !== input.targetUrl || htm !== "POST") {
    return { ok: false, code: "not_for_here" };
  }

  const nowSec = (input.nowMs ?? Date.now()) / 1_000;
  if (
    typeof iat !== "number" ||
    typeof exp !== "number" ||
    iat > nowSec + INBOUND_MAX_CLOCK_SKEW_SECONDS ||
    exp <= nowSec ||
    exp - iat > INBOUND_MAX_TOKEN_LIFE_SECONDS
  ) {
    return { ok: false, code: "not_now" };
  }

  const key = input.keys.get(signed.header.kid);
  if (!key || !signed.verify(key)) {
    return { ok: false, code: "wrong_key" };
  }

  const replayProfile = input.replayProfile ?? "default";
  if (replayProfile !== "default" && replayProfile !== "strict") {
    return { ok: false, code: "replay_profile_invalid" };
  }
  if (replayProfile === "strict" && typeof input.consumeJti !== "function") {
    return { ok: false, code: "replay_check_required" };
  }

  if (input.consumeJti) {
    const fresh = await input.consumeJti(`${iss}:${jti}`, exp * 1_000);
    if (!fresh) {
      return { ok: false, code: "used" };
    }
  }

  return {
    ok: true,
    issuer: iss,
    audience: input.targetUrl,
    jti,
    issuedAt: iat,
    expiresAt: exp,
  };
}

export class InboundRpcClient implements PomiInboundClient {
  private readonly cardUrl: string;
  private readonly privateKey: KeyObject;
  private readonly kid: string;
  private readonly version: string;
  private readonly messageRole: "user" | "ROLE_USER";
  private readonly jwtTyp?: string;
  private readonly fetchFn: HttpFetch;

  constructor(options: InboundClientOptions) {
    this.cardUrl = options.cardUrl;
    this.privateKey = options.privateKey;
    this.kid = options.kid;
    this.version = options.version === "0.3" ? "0.3" : "1.0";
    this.messageRole = options.messageRole === "ROLE_USER" ? "ROLE_USER" : "user";
    this.jwtTyp = options.jwtTyp;
    this.fetchFn = options.fetchFn ?? (fetch as HttpFetch);
  }

  private async postJsonRpc(
    targetUrl: string,
    method: string,
    params: JsonObject,
    requestId?: string | number,
  ): Promise<{ status: number; body: unknown }> {
    const token = mintInboundRequestToken({
      cardUrl: this.cardUrl,
      targetUrl,
      privateKey: this.privateKey,
      kid: this.kid,
      typ: this.jwtTyp,
    });
    const res = await this.fetchFn(targetUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${token}`,
        "a2a-version": this.version,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: requestId ?? randomId(8),
        method,
        params,
      }),
    });
    const body: unknown = await res.json();
    return { status: res.status, body };
  }

  async sendMessage(input: InboundSendMessageInput): Promise<InboundSendHttpResult> {
    const isV03 = this.version === "0.3";
    const part: JsonObject = isV03 ? { kind: "text", text: input.text } : { text: input.text };
    const message: JsonObject = {
      messageId: input.messageId ?? randomId(12),
      role: isV03 ? "user" : this.messageRole,
      parts: [part],
    };
    if (isV03) {
      message.kind = "message";
    }
    if (input.taskId) {
      message.taskId = input.taskId;
    }
    if (input.contextId) {
      message.contextId = input.contextId;
    }
    const params: JsonObject = { message };
    if (input.tenant) {
      params.tenant = input.tenant;
    }
    const method = isV03 ? "message/send" : "SendMessage";
    const out = await this.postJsonRpc(input.targetUrl, method, params, input.requestId);
    return {
      status: out.status,
      body: out.body as JsonRpcSendResponse,
    };
  }

  async getTask(input: InboundTaskQueryInput): Promise<InboundTaskHttpResult> {
    const params: JsonObject = { id: input.taskId };
    if (input.tenant) {
      params.tenant = input.tenant;
    }
    const method = this.version === "0.3" ? "tasks/get" : "GetTask";
    const out = await this.postJsonRpc(input.targetUrl, method, params, input.requestId);
    return {
      status: out.status,
      body: out.body as JsonRpcTaskResponse,
    };
  }

  async cancelTask(input: InboundTaskQueryInput): Promise<InboundTaskHttpResult> {
    const params: JsonObject = { id: input.taskId };
    if (input.tenant) {
      params.tenant = input.tenant;
    }
    const method = this.version === "0.3" ? "tasks/cancel" : "CancelTask";
    const out = await this.postJsonRpc(input.targetUrl, method, params, input.requestId);
    return {
      status: out.status,
      body: out.body as JsonRpcTaskResponse,
    };
  }
}

/** Creates an A2A v1.0 / v0.3 JSON-RPC 2.0 client that signs every request with a fresh ES256 JWT. */
export function createPomiInboundClient(options: InboundClientOptions): PomiInboundClient {
  return new InboundRpcClient(options);
}

/** Builds a public JWKS payload for hosting at the Agent Card's `jku` endpoint. */
export function buildJwksDocument(keys: readonly PublishedEcJwk[]): PublishedJwksDocument {
  return { keys: [...keys] };
}
