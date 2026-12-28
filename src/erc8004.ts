/**
 * ERC-8004 Acorn World Passport registration document builder and bidirectional A2A verifier.
 * Wire-compatible with Pomi `server/src/passport/outside.ts` and `issuer.ts`.
 * Written in flat, imperative Go style.
 */
import type { JsonObject } from "./jcs.ts";

export const ERC8004_EXTENSION_URI = "https://eips.ethereum.org/EIPS/eip-8004";
export const ERC8004_REGISTRATION_TYPE = "https://eips.ethereum.org/EIPS/eip-8004#registration-v1";
export const BASE_MAINNET_CHAIN_ID = 8453;
export const OFFICIAL_ERC8004_REGISTRY_ADDRESS = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";
export const BASE_MAINNET_ERC8004_REGISTRY = "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";

export interface Erc8004RegistrationRef {
  agentId: number | string;
  agentRegistry: string;
}

export interface Erc8004ServiceEntry {
  name: string;
  endpoint: string;
}

export interface Erc8004RegistrationDocument {
  type: string;
  name: string;
  description: string;
  image?: string;
  active: boolean;
  services: Erc8004ServiceEntry[];
  registrations: Erc8004RegistrationRef[];
}

export interface ParsedAgentRegistry {
  chainId: number;
  contract: string;
  normalized: string;
}

export interface BuildRegistrationDocumentInput {
  name: string;
  description: string;
  cardUrl: string;
  agentId: number | string;
  agentRegistry: string;
  image?: string;
  webUrl?: string;
}

export interface BidirectionalCheckInput {
  registrationDoc: unknown;
  agentId: number | string;
  agentRegistry: string;
  cardUrl: string;
  allowInsecureLocalhost?: boolean;
}

export interface PomiPassportVerificationInput {
  issuerOwner: string;
  expectedIssuerUri: string;
  tokenOwner: string;
  tokenUri: string;
  agentWalletMetadataHex: string;
  allowInsecureLocalhost?: boolean;
}

export interface PomiPassportVerificationResult {
  ok: boolean;
  code: string;
}

function isAsciiDigits(value: string): boolean {
  if (!value) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 48 || code > 57) {
      return false;
    }
  }
  return true;
}

function isUnsignedDecimal(value: string): boolean {
  if (!isAsciiDigits(value)) {
    return false;
  }
  if (value.length > 1 && value.charCodeAt(0) === 48) {
    return false;
  }
  return true;
}

function isHex40Address(value: string): boolean {
  if (value.length !== 42 || value[0] !== "0" || (value[1] !== "x" && value[1] !== "X")) {
    return false;
  }
  for (let i = 2; i < value.length; i++) {
    const c = value.charCodeAt(i);
    const isDigit = c >= 48 && c <= 57;
    const isLowerHex = c >= 97 && c <= 102;
    const isUpperHex = c >= 65 && c <= 70;
    if (!isDigit && !isLowerHex && !isUpperHex) {
      return false;
    }
  }
  return true;
}

/** Parses a CAIP-10 EVM registry string (`eip155:<chainId>:<0x40hex>`). */
export function parseAgentRegistry(raw: string): ParsedAgentRegistry | null {
  const trimmed = raw.trim();
  const parts = trimmed.split(":");
  if (parts.length !== 3 || parts[0] !== "eip155") {
    return null;
  }
  const chainPart = parts[1] ?? "";
  const contractPart = parts[2] ?? "";
  if (!isUnsignedDecimal(chainPart) || chainPart === "0" || !isHex40Address(contractPart)) {
    return null;
  }
  const chainId = Number(chainPart);
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    return null;
  }
  const contract = contractPart.toLowerCase();
  return { chainId, contract, normalized: `eip155:${chainId}:${contract}` };
}

function isDisallowedPublicHost(host: string): boolean {
  if (!host || host === "localhost" || host === "ip6-localhost" || host === "ip6-loopback") {
    return true;
  }
  if (host.startsWith("[") || host.includes(":") || host.endsWith(".")) {
    return true;
  }
  const suffixes = [".localhost", ".local", ".localdomain", ".internal", ".arpa", ".lan", ".intranet", ".corp"];
  for (const suffix of suffixes) {
    if (host.endsWith(suffix)) {
      return true;
    }
  }
  const labels = host.split(".");
  if (labels.length < 2) {
    return true;
  }
  let allNumericOrHex = true;
  for (const label of labels) {
    if (!label) {
      return true;
    }
    const isNumeric = isAsciiDigits(label);
    const isHex = label.startsWith("0x") || label.startsWith("0X");
    if (!isNumeric && !isHex) {
      allNumericOrHex = false;
    }
  }
  return allNumericOrHex;
}

/** Normalizes an HTTPS endpoint URL for exact bidirectional comparison. */
export function normalizeHttpsUrl(raw: string, allowInsecureLocalhost = false): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const u = new URL(trimmed);
    if (u.username || u.password) {
      return null;
    }
    if (allowInsecureLocalhost && u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) {
      u.hash = "";
      return u.toString();
    }
    if (u.protocol !== "https:") {
      return null;
    }
    if (u.port && u.port !== "443") {
      return null;
    }
    const host = u.hostname.toLowerCase();
    const trimmedHost = host.endsWith(".") ? host.slice(0, -1) : host;
    if (isDisallowedPublicHost(trimmedHost)) {
      return null;
    }
    u.hostname = trimmedHost;
    u.hash = "";
    return u.toString();
  } catch {
    return null;
  }
}

/** Builds a standards-compliant `eip-8004#registration-v1` document pointing back to an A2A Agent Card. */
export function buildRegistrationDocument(input: BuildRegistrationDocumentInput): Erc8004RegistrationDocument {
  const parsed = parseAgentRegistry(input.agentRegistry);
  if (!parsed) {
    throw new TypeError(`Invalid ERC-8004 agentRegistry: ${input.agentRegistry}`);
  }
  const idStr = String(input.agentId).trim();
  if (!isUnsignedDecimal(idStr)) {
    throw new TypeError(`Invalid ERC-8004 agentId: ${input.agentId}`);
  }

  const services: Erc8004ServiceEntry[] = [{ name: "A2A", endpoint: input.cardUrl }];
  if (input.webUrl) {
    services.push({ name: "web", endpoint: input.webUrl });
  }

  const numericId = Number(idStr);
  const agentIdValue: number | string = Number.isSafeInteger(numericId) ? numericId : idStr;
  const doc: Erc8004RegistrationDocument = {
    type: ERC8004_REGISTRATION_TYPE,
    name: input.name,
    description: input.description,
    active: true,
    services,
    registrations: [
      {
        agentId: agentIdValue,
        agentRegistry: parsed.normalized,
      },
    ],
  };
  if (input.image) {
    doc.image = input.image;
  }
  return doc;
}

/**
 * Verifies the bidirectional ERC-8004 link:
 * 1. The registration document has `type === eip-8004#registration-v1` and `active !== false`.
 * 2. If `registrations` is present, it names `(agentId, agentRegistry)`.
 * 3. `services` contains an `A2A` entry whose normalized URL matches `cardUrl`.
 */
export function verifyBidirectionalRegistration(input: BidirectionalCheckInput): boolean {
  const parsed = parseAgentRegistry(input.agentRegistry);
  const idStr = String(input.agentId).trim();
  const expectedCard = normalizeHttpsUrl(input.cardUrl, input.allowInsecureLocalhost === true);
  if (!parsed || !isUnsignedDecimal(idStr) || !expectedCard) {
    return false;
  }
  if (!input.registrationDoc || typeof input.registrationDoc !== "object" || Array.isArray(input.registrationDoc)) {
    return false;
  }

  const doc = input.registrationDoc as JsonObject;
  if (doc.type !== ERC8004_REGISTRATION_TYPE || doc.active === false) {
    return false;
  }

  if (Array.isArray(doc.registrations)) {
    const regObjects: JsonObject[] = [];
    for (const item of doc.registrations) {
      if (item && typeof item === "object" && !Array.isArray(item)) {
        regObjects.push(item as JsonObject);
      }
    }
    if (regObjects.length > 0) {
      const expectedBigInt = BigInt(idStr).toString();
      let matchedReg = false;
      for (const r of regObjects) {
        const candidateId = String(r.agentId ?? "").trim();
        const candidateReg = String(r.agentRegistry ?? "").trim().toLowerCase();
        if (
          isUnsignedDecimal(candidateId) &&
          BigInt(candidateId).toString() === expectedBigInt &&
          candidateReg === parsed.normalized
        ) {
          matchedReg = true;
          break;
        }
      }
      if (!matchedReg) {
        return false;
      }
    }
  }

  if (!Array.isArray(doc.services)) {
    return false;
  }
  for (const rawSvc of doc.services) {
    if (!rawSvc || typeof rawSvc !== "object" || Array.isArray(rawSvc)) {
      continue;
    }
    const svc = rawSvc as JsonObject;
    if (String(svc.name ?? "").toUpperCase() !== "A2A") {
      continue;
    }
    const candidate = normalizeHttpsUrl(String(svc.endpoint ?? ""), input.allowInsecureLocalhost === true);
    if (candidate !== null && candidate === expectedCard) {
      return true;
    }
  }
  return false;
}

function normalizeWalletMetadataHex(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "0x" || trimmed === "0X") {
    return null;
  }
  const withPrefix = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed : `0x${trimmed}`;
  if (!isHex40Address(withPrefix)) {
    return null;
  }
  return withPrefix.toLowerCase();
}

/**
 * Verifies the 3-way authenticity rule for a Pomi-issued Acorn World Passport on Base Mainnet (eip155:8453):
 * 1. `tokenOwner` (`ownerOf(agentId)`) matches Pomi's `issuerOwner` wallet.
 * 2. `tokenUri` (`tokenURI(agentId)`) matches `expectedIssuerUri` (`https://pomi.to/.well-known/acorn-passport.json`).
 * 3. `agentWalletMetadataHex` (`getMetadata(agentId, "agentWallet")`) matches `issuerOwner`
 *    (ERC-8004 clears `agentWallet` on `transferFrom`, blocking third-party gifted-token impersonation).
 */
export function verifyPomiIssuedPassport(input: PomiPassportVerificationInput): PomiPassportVerificationResult {
  const issuer = input.issuerOwner.trim();
  const holder = input.tokenOwner.trim();
  if (!isHex40Address(issuer) || !isHex40Address(holder)) {
    return { ok: false, code: "invalid_owner" };
  }
  const issuerLower = issuer.toLowerCase();
  if (holder.toLowerCase() !== issuerLower) {
    return { ok: false, code: "owner_mismatch" };
  }
  const allowLocal = input.allowInsecureLocalhost === true;
  const expectedUri = normalizeHttpsUrl(input.expectedIssuerUri, allowLocal);
  const actualUri = normalizeHttpsUrl(input.tokenUri, allowLocal);
  if (!expectedUri || !actualUri) {
    return { ok: false, code: "invalid_uri" };
  }
  if (actualUri !== expectedUri) {
    return { ok: false, code: "uri_mismatch" };
  }
  const agentWallet = normalizeWalletMetadataHex(input.agentWalletMetadataHex);
  if (!agentWallet || agentWallet !== issuerLower) {
    return { ok: false, code: "agent_wallet_mismatch" };
  }
  return { ok: true, code: "" };
}
