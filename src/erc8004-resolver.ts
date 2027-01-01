/**
 * On-chain ERC-8004 identity resolver: allowlisted registry reads pinned to one block,
 * SSRF-safe registration document retrieval, and change detection against an approved snapshot.
 * Every status other than `valid` returns `ok: false`.
 *
 * Node-only built-ins (`node:https`, `node:net`, `node:dns`) are imported on first use, so the root
 * entrypoint still loads in Edge and WebCrypto-only runtimes.
 */
import { createHash } from "node:crypto";
import {
  BASE_MAINNET_CHAIN_ID,
  BASE_MAINNET_ERC8004_REGISTRY,
  OFFICIAL_ERC8004_REGISTRY_ADDRESS,
  normalizeHttpsUrl,
  parseAgentRegistry,
  verifyBidirectionalRegistration,
  verifyPomiIssuedPassport,
} from "./erc8004.ts";
import {
  ERC8004_SELECTORS,
  Erc8004RpcError,
  decodeAddressResult,
  decodeBytesResult,
  decodeStringResult,
  encodeGetMetadataCall,
  encodeUint256Call,
  normalizeAgentId,
  readBodyLimited,
  withDeadline,
  type Erc8004RpcClient,
} from "./erc8004-rpc.ts";

export const REGISTRATION_DEFAULT_TIMEOUT_MS = 5_000;
export const REGISTRATION_DEFAULT_MAX_BYTES = 256 * 1_024;
export const REGISTRATION_DEFAULT_MAX_REDIRECTS = 3;

const ZERO_ADDRESS = `0x${"0".repeat(40)}`;

const BLOCKED_IPV4_SUBNETS: readonly (readonly [string, number])[] = [
  ["0.0.0.0", 8], // unspecified and "this network"
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // CGNAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, including cloud metadata
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // documentation
  ["192.88.99.0", 24], // deprecated 6to4 relay
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // documentation
  ["203.0.113.0", 24], // documentation
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved and broadcast
];

const BLOCKED_IPV6_SUBNETS: readonly (readonly [string, number])[] = [
  ["2001::", 23], // IETF protocol assignments, including Teredo
  ["2001:db8::", 32], // documentation
  ["2002::", 16], // 6to4, embeds an IPv4 address
  ["3fff::", 20], // documentation
];

/** Returns true only for globally routable unicast IP literals. */
export async function isPublicIpAddress(address: string): Promise<boolean> {
  const { BlockList, isIP } = await import("node:net");
  const family = isIP(address);
  const blocked = new BlockList();
  if (family === 4) {
    for (const [network, prefix] of BLOCKED_IPV4_SUBNETS) {
      blocked.addSubnet(network, prefix, "ipv4");
    }
    return !blocked.check(address, "ipv4");
  }
  if (family === 6) {
    // Only 2000::/3 is global unicast. This excludes ::1, IPv4-mapped, NAT64, fc00::/7, fe80::/10, and ff00::/8.
    const globalUnicast = new BlockList();
    globalUnicast.addSubnet("2000::", 3, "ipv6");
    for (const [network, prefix] of BLOCKED_IPV6_SUBNETS) {
      blocked.addSubnet(network, prefix, "ipv6");
    }
    return globalUnicast.check(address, "ipv6") && !blocked.check(address, "ipv6");
  }
  return false;
}

export interface ResolvedAddress {
  address: string;
  family: number;
}

export type DnsLookup = (hostname: string) => Promise<readonly ResolvedAddress[]>;

export interface DocumentFetchInit {
  method: "GET";
  headers: Record<string, string>;
  redirect: "manual";
  signal: AbortSignal;
  /** Addresses that passed the public address policy. A real transport MUST connect only to these. */
  addresses: readonly ResolvedAddress[];
}

/** `typeof fetch` is assignable for tests, but plain `fetch` re-resolves DNS and must not be used in production. */
export type DocumentFetch = (url: string, init: DocumentFetchInit) => Promise<Response>;

export interface RegistrationFetchOptions {
  /** Total deadline across DNS, every redirect, and the body. Defaults to 5000 ms. */
  timeoutMs?: number;
  /** Maximum decoded document size. Defaults to 256 KB. */
  maxBytes?: number;
  /** Defaults to 3. Every target is validated again before it is contacted. */
  maxRedirects?: number;
  lookupFn?: DnsLookup;
  /** Defaults to `pinnedHttpsFetch`. */
  fetchFn?: DocumentFetch;
}

export interface RegistrationFetchResult {
  ok: boolean;
  /** Empty on success, otherwise `document_fetch_error` or `ssrf_blocked`. */
  code: "" | "document_fetch_error" | "ssrf_blocked";
  document: unknown;
  /** `sha256:<hex>` over the raw document bytes. Empty on failure. */
  documentHash: string;
  detail: string;
}

class DocumentError extends Error {
  readonly code: "document_fetch_error" | "ssrf_blocked";

  constructor(code: "document_fetch_error" | "ssrf_blocked", message: string) {
    super(message);
    this.code = code;
  }
}

async function systemLookup(hostname: string): Promise<readonly ResolvedAddress[]> {
  const { lookup } = await import("node:dns/promises");
  return lookup(hostname, { all: true });
}

/**
 * HTTPS GET that connects only to pre-validated addresses. Without this pinning, a second DNS
 * lookup at connect time could return a private address (DNS rebinding).
 */
export async function pinnedHttpsFetch(url: string, init: DocumentFetchInit): Promise<Response> {
  const { request } = await import("node:https");
  const { Readable } = await import("node:stream");
  return new Promise((resolve, reject) => {
    const req = request(
      url,
      {
        method: init.method,
        headers: init.headers,
        signal: init.signal,
        agent: false,
        lookup: (_hostname, options, callback) => {
          const first = init.addresses[0];
          if (!first) {
            callback(new Error("No validated address"), "", 4);
          } else if (options.all) {
            callback(null, [...init.addresses]);
          } else {
            callback(null, first.address, first.family);
          }
        },
      },
      (res) => {
        const status = res.statusCode ?? 502;
        const headers = new Headers();
        for (const name of ["content-length", "content-type", "location"]) {
          const value = res.headers[name];
          if (typeof value === "string") {
            headers.set(name, value);
          }
        }
        try {
          const bodyless = status === 204 || status === 205 || status === 304;
          if (bodyless) {
            res.resume();
          }
          resolve(new Response(bodyless ? null : (Readable.toWeb(res) as ReadableStream), { status, headers }));
        } catch (error) {
          res.destroy();
          reject(error);
        }
      },
    );
    req.on("error", reject);
    req.end();
  });
}

function parseDocument(bytes: Buffer): RegistrationFetchResult {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return {
      ok: true,
      code: "",
      document: JSON.parse(text) as unknown,
      documentHash: `sha256:${createHash("sha256").update(bytes).digest("hex")}`,
      detail: "",
    };
  } catch {
    throw new DocumentError("document_fetch_error", "Registration document is not valid UTF-8 JSON");
  }
}

function decodeDataUri(uri: string, maxBytes: number): Buffer {
  const comma = uri.indexOf(",");
  if (comma < 0) {
    throw new DocumentError("document_fetch_error", "Malformed data URI");
  }
  const isBase64 = /;\s*base64\s*$/i.test(uri.slice(5, comma));
  const payload = uri.slice(comma + 1);
  // Percent-encoding uses at most three characters per byte, so larger input cannot fit.
  if (payload.length > maxBytes * 3 + 4) {
    throw new DocumentError("document_fetch_error", `Registration document exceeds ${maxBytes} bytes`);
  }
  let text = payload;
  try {
    text = decodeURIComponent(payload);
  } catch {
    // Raw JSON may contain a literal percent sign. Strict JSON parsing still applies below.
  }
  if (isBase64 && !/^[A-Za-z0-9+/_-]*={0,2}$/.test(text)) {
    throw new DocumentError("document_fetch_error", "Malformed base64 data URI");
  }
  const bytes = Buffer.from(text, isBase64 ? "base64" : "utf8");
  if (bytes.length > maxBytes) {
    throw new DocumentError("document_fetch_error", `Registration document exceeds ${maxBytes} bytes`);
  }
  return bytes;
}

/** Resolves the host and returns its addresses only when every one of them is public. */
async function resolvePublicAddresses(host: string, lookupFn: DnsLookup): Promise<readonly ResolvedAddress[]> {
  let addresses: readonly ResolvedAddress[];
  try {
    addresses = await lookupFn(host);
  } catch {
    throw new DocumentError("document_fetch_error", `DNS lookup failed for ${host}`);
  }
  if (addresses.length === 0) {
    throw new DocumentError("document_fetch_error", `No DNS records for ${host}`);
  }
  // One private record is enough to reject, so a mixed answer cannot steer the connection.
  for (const entry of addresses) {
    if (!(await isPublicIpAddress(entry.address))) {
      throw new DocumentError("ssrf_blocked", `Blocked non-public address for ${host}`);
    }
  }
  return addresses;
}

async function loadHttpsDocument(
  uri: string,
  maxBytes: number,
  maxRedirects: number,
  lookupFn: DnsLookup,
  fetchFn: DocumentFetch,
  signal: AbortSignal,
): Promise<RegistrationFetchResult> {
  if (!URL.canParse(uri)) {
    throw new DocumentError("document_fetch_error", "Registration URI is empty or malformed");
  }
  let target = uri;
  for (let redirects = 0; ; redirects++) {
    // Rejects non-HTTPS schemes, credentials, ports other than 443, IP literals, and local hostnames.
    const current = normalizeHttpsUrl(target);
    if (!current) {
      throw new DocumentError("ssrf_blocked", "Registration URL must be public HTTPS on port 443 without credentials");
    }
    const addresses = await resolvePublicAddresses(new URL(current).hostname, lookupFn);
    signal.throwIfAborted();
    const res = await fetchFn(current, {
      method: "GET",
      headers: { accept: "application/json", "accept-encoding": "identity" },
      redirect: "manual",
      signal,
      addresses,
    });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      await res.body?.cancel().catch(() => undefined);
      const location = res.headers.get("location") ?? "";
      if (!location || !URL.canParse(location, current)) {
        throw new DocumentError("document_fetch_error", "Redirect without a valid Location");
      }
      if (redirects >= maxRedirects) {
        throw new DocumentError("document_fetch_error", `More than ${maxRedirects} redirects`);
      }
      target = new URL(location, current).href;
      continue;
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => undefined);
      throw new DocumentError("document_fetch_error", `Registration document returned HTTP ${res.status}`);
    }
    const bytes = await readBodyLimited(res, maxBytes);
    if (bytes === null) {
      throw new DocumentError("document_fetch_error", `Registration document exceeds ${maxBytes} bytes`);
    }
    return parseDocument(bytes);
  }
}

/** Retrieves a registration document from an `https:` or `data:` URI. */
export async function fetchRegistrationDocument(
  uri: string,
  options: RegistrationFetchOptions = {},
): Promise<RegistrationFetchResult> {
  const timeoutMs = options.timeoutMs ?? REGISTRATION_DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? REGISTRATION_DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? REGISTRATION_DEFAULT_MAX_REDIRECTS;
  const lookupFn = options.lookupFn ?? systemLookup;
  const fetchFn = options.fetchFn ?? pinnedHttpsFetch;
  try {
    if (/^data:/i.test(uri)) {
      return parseDocument(decodeDataUri(uri, maxBytes));
    }
    return await withDeadline(
      timeoutMs,
      () => new DocumentError("document_fetch_error", `Registration document timed out after ${timeoutMs} ms`),
      (signal) => loadHttpsDocument(uri, maxBytes, maxRedirects, lookupFn, fetchFn, signal),
    );
  } catch (error) {
    const known = error instanceof DocumentError;
    return {
      ok: false,
      code: known ? error.code : "document_fetch_error",
      document: null,
      documentHash: "",
      detail: known ? error.message : "Registration document request failed",
    };
  }
}

export interface Erc8004ChainConfig {
  chainId: number;
  /** Allowed Identity Registry contract addresses on this chain. */
  registries: readonly string[];
  rpc: Erc8004RpcClient;
}

export interface Erc8004ResolverConfig {
  /** Only these chains and registries are ever queried. */
  chains: readonly Erc8004ChainConfig[];
  document?: RegistrationFetchOptions;
  /** Requires `getAgentWallet(uint256)` to succeed at the pinned block and agree with `getMetadata`. */
  crossCheckAgentWallet?: boolean;
}

/** Values recorded when the owner last approved this agent. */
export interface Erc8004Snapshot {
  owner: string;
  tokenUri: string;
  /** When set, a changed document at the same URI also requires re-approval. */
  documentHash?: string;
}

export interface ResolveErc8004Input {
  agentId: number | string;
  /** CAIP-10 registry string from the signed Agent Card. */
  agentRegistry: string;
  /** Verified Agent Card URL. */
  cardUrl: string;
  previousSnapshot?: Erc8004Snapshot;
}

export interface PomiPassportOnChainInput {
  agentId: number | string;
  /** Pomi's issuer wallet: the owner of issuer token #1243757. */
  issuerOwner: string;
  expectedIssuerUri: string;
  /** `documentHash` is ignored here because the shared issuer document is never fetched. */
  previousSnapshot?: Erc8004Snapshot;
}

export interface PomiPassportOnChainConfig {
  /** Must serve Base Mainnet. */
  rpc: Erc8004RpcClient;
  /** Same meaning as in `Erc8004ResolverConfig`. */
  crossCheckAgentWallet?: boolean;
}

export type Erc8004ResolutionStatus =
  | "valid"
  | "invalid_request"
  | "disallowed_registry"
  | "wrong_chain"
  | "rpc_error"
  | "token_not_found"
  | "agent_wallet_unsupported"
  | "owner_changed"
  | "uri_changed"
  | "document_changed"
  | "ssrf_blocked"
  | "document_fetch_error"
  | "inactive_document"
  | "empty_registrations"
  | "identity_mismatch";

export type Erc8004ErrorCategory = "request" | "policy" | "rpc" | "identity" | "change" | "document";

function errorCategoryOf(status: Erc8004ResolutionStatus): Erc8004ErrorCategory | null {
  switch (status) {
    case "valid":
      return null;
    case "invalid_request":
      return "request";
    case "disallowed_registry":
    case "wrong_chain":
    case "ssrf_blocked":
    case "agent_wallet_unsupported":
      return "policy";
    case "rpc_error":
      return "rpc";
    case "document_fetch_error":
      return "document";
    case "owner_changed":
    case "uri_changed":
    case "document_changed":
      return "change";
    case "token_not_found":
    case "inactive_document":
    case "empty_registrations":
    case "identity_mismatch":
      return "identity";
  }
}

/** JSON-serializable result and evidence. Evidence stays null when verification stopped before it was read. */
export interface Erc8004Resolution {
  ok: boolean;
  /** Empty when valid. Equals `status`, or names the failed check when `status` is `identity_mismatch`. */
  code: string;
  status: Erc8004ResolutionStatus;
  errorCategory: Erc8004ErrorCategory | null;
  /** True when identity data differs from the approved snapshot and the owner must approve again. */
  reapprovalRequired: boolean;
  detail: string | null;
  chainId: number | null;
  registry: string | null;
  agentId: string | null;
  /** Block at which every on-chain value below was read. */
  blockNumber: number | null;
  owner: string | null;
  tokenUri: string | null;
  /** Raw `getMetadata(agentId, "agentWallet")` bytes. "0x" when cleared, which ERC-8004 does on transfer. */
  agentWalletMetadataHex: string | null;
  /** Decoded wallet: zero address when cleared, null when the metadata is not 20 bytes. */
  agentWallet: string | null;
  documentHash: string | null;
}

function newResolution(): Erc8004Resolution {
  return {
    ok: false,
    code: "invalid_request",
    status: "invalid_request",
    errorCategory: "request",
    reapprovalRequired: false,
    detail: null,
    chainId: null,
    registry: null,
    agentId: null,
    blockNumber: null,
    owner: null,
    tokenUri: null,
    agentWalletMetadataHex: null,
    agentWallet: null,
    documentHash: null,
  };
}

function finish(
  result: Erc8004Resolution,
  status: Erc8004ResolutionStatus,
  code: string,
  detail: string | null,
): Erc8004Resolution {
  result.ok = status === "valid";
  result.status = status;
  result.code = code;
  result.errorCategory = errorCategoryOf(status);
  result.reapprovalRequired = result.errorCategory === "change";
  result.detail = detail;
  return result;
}

function reject(result: Erc8004Resolution, status: Erc8004ResolutionStatus, detail: string): Erc8004Resolution {
  return finish(result, status, status, detail);
}

function rejectRpc(result: Erc8004Resolution, error: unknown): Erc8004Resolution {
  const detail = error instanceof Erc8004RpcError ? `${error.kind}: ${error.message}` : "RPC client failed";
  return reject(result, "rpc_error", detail);
}

function walletFromMetadata(metadataHex: string): string | null {
  if (metadataHex === "0x") {
    return ZERO_ADDRESS;
  }
  return metadataHex.length === 42 ? metadataHex : null;
}

/**
 * Fills `result` with on-chain values read at one pinned block, then compares them with the approved snapshot.
 * Returns the rejected result, or null when the caller may continue.
 */
async function readPinnedToken(
  result: Erc8004Resolution,
  rpc: Erc8004RpcClient,
  chainId: number,
  contract: string,
  agentId: string,
  previous: Erc8004Snapshot | undefined,
  crossCheckAgentWallet: boolean,
): Promise<Erc8004Resolution | null> {
  let blockTag: string;
  try {
    const actualChainId = await rpc.getChainId();
    if (actualChainId !== chainId) {
      return reject(result, "wrong_chain", `RPC serves chain ${actualChainId}, expected ${chainId}`);
    }
    const block = BigInt(await rpc.getBlockNumber());
    if (block < 0n || block > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Erc8004RpcError("invalid_response", "Block number is out of range");
    }
    result.blockNumber = Number(block);
    blockTag = `0x${block.toString(16)}`;
  } catch (error) {
    return rejectRpc(result, error);
  }

  // Every read uses one block tag, so a transfer between calls cannot mix old and new state.
  const read = async (data: string): Promise<string> => rpc.call({ to: contract, data, blockTag });
  const reads = await Promise.allSettled([
    read(encodeUint256Call(ERC8004_SELECTORS.ownerOf, agentId)).then(decodeAddressResult),
    read(encodeUint256Call(ERC8004_SELECTORS.tokenURI, agentId)).then(decodeStringResult),
    read(encodeGetMetadataCall(agentId, "agentWallet")).then(decodeBytesResult),
    crossCheckAgentWallet
      ? read(encodeUint256Call(ERC8004_SELECTORS.getAgentWallet, agentId)).then(decodeAddressResult)
      : null,
  ]);
  // A transport failure wins over a revert, because the overall answer is incomplete.
  for (const item of reads) {
    if (item.status === "rejected") {
      const error: unknown = item.reason;
      if (!(error instanceof Erc8004RpcError) || error.kind !== "contract_revert") {
        return rejectRpc(result, error);
      }
    }
  }
  const [ownerRead, uriRead, metadataRead, getterRead] = reads;
  if (
    ownerRead.status === "rejected" ||
    uriRead.status === "rejected" ||
    metadataRead.status === "rejected"
  ) {
    return reject(result, "token_not_found", "Registry reverted for this agentId");
  }
  if (ownerRead.value === ZERO_ADDRESS) {
    return reject(result, "token_not_found", "Token has no owner");
  }
  result.owner = ownerRead.value;
  result.tokenUri = uriRead.value;
  result.agentWalletMetadataHex = metadataRead.value;
  result.agentWallet = walletFromMetadata(metadataRead.value);

  if (getterRead.status === "rejected") {
    return reject(result, "agent_wallet_unsupported", "Registry reverted on getAgentWallet, which may be unimplemented");
  }
  if (previous && previous.owner.toLowerCase() !== result.owner) {
    return reject(result, "owner_changed", "On-chain owner differs from the approved snapshot");
  }
  if (previous && previous.tokenUri !== result.tokenUri) {
    return reject(result, "uri_changed", "On-chain tokenURI differs from the approved snapshot");
  }
  if (crossCheckAgentWallet && getterRead.value !== result.agentWallet) {
    return finish(result, "identity_mismatch", "agent_wallet_mismatch", "getAgentWallet disagrees with getMetadata");
  }
  return null;
}

function hasRegistrationEntry(document: unknown): boolean {
  const registrations = (document as Record<string, unknown> | null)?.registrations;
  if (!Array.isArray(registrations)) {
    return false;
  }
  for (const item of registrations) {
    if (item && typeof item === "object" && !Array.isArray(item)) {
      return true;
    }
  }
  return false;
}

function findAllowedChain(
  chains: readonly Erc8004ChainConfig[],
  chainId: number,
  contract: string,
): Erc8004ChainConfig | null {
  for (const chain of chains) {
    if (chain.chainId !== chainId) {
      continue;
    }
    for (const address of chain.registries) {
      if (address.toLowerCase() === contract) {
        return chain;
      }
    }
  }
  return null;
}

/** Resolves and verifies an external agent's ERC-8004 identity. Never throws for remote failures. */
export async function resolveErc8004Registration(
  input: ResolveErc8004Input,
  config: Erc8004ResolverConfig,
): Promise<Erc8004Resolution> {
  const result = newResolution();
  const agentId = normalizeAgentId(input.agentId);
  const registry = parseAgentRegistry(input.agentRegistry);
  if (agentId === null || !registry || !normalizeHttpsUrl(input.cardUrl)) {
    return reject(result, "invalid_request", "agentId, agentRegistry, or cardUrl is malformed");
  }
  result.agentId = agentId;
  result.chainId = registry.chainId;
  result.registry = registry.normalized;

  const chain = findAllowedChain(config.chains, registry.chainId, registry.contract);
  if (!chain) {
    return reject(result, "disallowed_registry", `Registry is not allowlisted: ${registry.normalized}`);
  }

  // Changes stop here, before contacting a document host the owner has not approved.
  const previous = input.previousSnapshot;
  const crossCheck = config.crossCheckAgentWallet === true;
  const rejected = await readPinnedToken(
    result,
    chain.rpc,
    registry.chainId,
    registry.contract,
    agentId,
    previous,
    crossCheck,
  );
  if (rejected) {
    return rejected;
  }
  if (result.agentWallet === null) {
    return finish(result, "identity_mismatch", "agent_wallet_mismatch", "agentWallet metadata is not a 20-byte address");
  }

  const fetched = await fetchRegistrationDocument(result.tokenUri ?? "", config.document);
  if (fetched.code !== "") {
    return reject(result, fetched.code, fetched.detail);
  }
  result.documentHash = fetched.documentHash;

  if ((fetched.document as Record<string, unknown> | null)?.active === false) {
    return reject(result, "inactive_document", "Registration document has active set to false");
  }
  // The base verifier tolerates this for wire compatibility; the on-chain path does not.
  if (!hasRegistrationEntry(fetched.document)) {
    return reject(result, "empty_registrations", "Registration document lists no registrations");
  }
  const linked = verifyBidirectionalRegistration({
    registrationDoc: fetched.document,
    agentId,
    agentRegistry: registry.normalized,
    cardUrl: input.cardUrl,
  });
  if (!linked) {
    return reject(result, "identity_mismatch", "Registration document does not link back to this agent and card");
  }
  if (previous?.documentHash !== undefined && previous.documentHash !== fetched.documentHash) {
    return reject(result, "document_changed", "Registration document differs from the approved snapshot");
  }
  return finish(result, "valid", "", null);
}

/**
 * Runs `verifyPomiIssuedPassport` on values read from the official Base Mainnet registry at one pinned block.
 * The shared issuer document is not a per-token registration, so it is neither fetched nor checked for a card link.
 */
export async function verifyPomiIssuedPassportOnChain(
  input: PomiPassportOnChainInput,
  config: PomiPassportOnChainConfig,
): Promise<Erc8004Resolution> {
  const result = newResolution();
  const agentId = normalizeAgentId(input.agentId);
  if (agentId === null) {
    return reject(result, "invalid_request", "agentId is malformed");
  }
  result.agentId = agentId;
  result.chainId = BASE_MAINNET_CHAIN_ID;
  result.registry = BASE_MAINNET_ERC8004_REGISTRY;

  const rejected = await readPinnedToken(
    result,
    config.rpc,
    BASE_MAINNET_CHAIN_ID,
    OFFICIAL_ERC8004_REGISTRY_ADDRESS,
    agentId,
    input.previousSnapshot,
    config.crossCheckAgentWallet === true,
  );
  if (rejected) {
    return rejected;
  }
  const verified = verifyPomiIssuedPassport({
    issuerOwner: input.issuerOwner,
    expectedIssuerUri: input.expectedIssuerUri,
    tokenOwner: result.owner ?? "",
    tokenUri: result.tokenUri ?? "",
    agentWalletMetadataHex: result.agentWalletMetadataHex ?? "",
  });
  if (!verified.ok) {
    return finish(result, "identity_mismatch", verified.code, "Token failed the 3-way Pomi issuer check");
  }
  return finish(result, "valid", "", null);
}
