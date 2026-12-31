/**
 * Minimal read-only JSON-RPC 2.0 client and ABI codec for the ERC-8004 Identity Registry.
 * Uses only native `fetch`; never signs or submits transactions.
 */

/** First 4 bytes of keccak256 over each canonical signature (recomputed in `test/erc8004-onchain.test.ts`). */
export const ERC8004_SELECTORS = {
  /** `ownerOf(uint256)` */
  ownerOf: "0x6352211e",
  /** `tokenURI(uint256)` */
  tokenURI: "0xc87b56dd",
  /** `getMetadata(uint256,string)` */
  getMetadata: "0xcb4799f2",
  /** `getAgentWallet(uint256)`, used only for the optional cross-check. */
  getAgentWallet: "0x00339509",
} as const;

export const ERC8004_RPC_DEFAULT_TIMEOUT_MS = 5_000;
export const ERC8004_RPC_DEFAULT_MAX_RESPONSE_BYTES = 2 * 1_024 * 1_024;

/**
 * - `contract_revert`: the node executed the call and the contract reverted (for example, nonexistent token).
 * - every other kind: no trustworthy answer was obtained from the chain.
 */
export type Erc8004RpcErrorKind = "contract_revert" | "network" | "timeout" | "http" | "json_rpc" | "invalid_response";

export class Erc8004RpcError extends Error {
  readonly kind: Erc8004RpcErrorKind;

  constructor(kind: Erc8004RpcErrorKind, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "Erc8004RpcError";
    this.kind = kind;
  }
}

/**
 * Read-only chain access used by the resolver. viem or ethers users can implement this directly.
 *
 * Implementations MUST throw `new Erc8004RpcError("contract_revert", ...)` when the contract reverts.
 * Any other thrown value is treated as a transport failure and never as a missing token.
 */
export interface Erc8004RpcClient {
  /** `eth_chainId` */
  getChainId(): Promise<number>;
  /** `eth_blockNumber` */
  getBlockNumber(): Promise<bigint>;
  /** `eth_call` at an explicit hex block tag. Returns 0x-prefixed return data. */
  call(input: { to: string; data: string; blockTag: string }): Promise<string>;
}

export interface Erc8004RpcClientOptions {
  /** Operator-configured RPC endpoint. This is trusted configuration, never caller input. */
  url: string;
  /** Deadline for one request, including reading its body. Defaults to 5000 ms. */
  timeoutMs?: number;
  maxResponseBytes?: number;
  fetchFn?: typeof fetch;
}

const MAX_UINT256 = (1n << 256n) - 1n;
const UINT_RE = /^(?:0|[1-9][0-9]*)$/;
const QUANTITY_RE = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/;
const HEX_DATA_RE = /^0x(?:[0-9a-fA-F]{2})*$/;

/** Normalizes a decimal uint256 agent id, or returns null when it is malformed or out of range. */
export function normalizeAgentId(raw: number | string | bigint): string | null {
  if (typeof raw === "number" && !Number.isSafeInteger(raw)) {
    return null;
  }
  const text = String(raw).trim();
  if (text.length > 78 || !UINT_RE.test(text)) {
    return null;
  }
  return BigInt(text) <= MAX_UINT256 ? text : null;
}

/** ABI-encodes a call that takes one `uint256` argument. */
export function encodeUint256Call(selector: string, value: number | string | bigint): string {
  const normalized = normalizeAgentId(value);
  if (normalized === null) {
    throw new TypeError(`Invalid uint256: ${String(value)}`);
  }
  return `${selector}${BigInt(normalized).toString(16).padStart(64, "0")}`;
}

/** ABI-encodes `getMetadata(agentId, key)`: agentId word, offset word (0x40), key length word, padded key. */
export function encodeGetMetadataCall(agentId: number | string | bigint, key: string): string {
  const keyHex = Buffer.from(key, "utf8").toString("hex");
  const head = encodeUint256Call(ERC8004_SELECTORS.getMetadata, agentId);
  const offset = "40".padStart(64, "0");
  const length = (keyHex.length / 2).toString(16).padStart(64, "0");
  return `${head}${offset}${length}${keyHex.padEnd(Math.ceil(keyHex.length / 64) * 64, "0")}`;
}

function toReturnBytes(data: string): Buffer {
  if (typeof data !== "string" || !HEX_DATA_RE.test(data)) {
    throw new Erc8004RpcError("invalid_response", "Return data is not 0x-prefixed hex");
  }
  return Buffer.from(data.slice(2), "hex");
}

/** Decodes a single ABI `address` return value into lowercase hex. */
export function decodeAddressResult(data: string): string {
  const bytes = toReturnBytes(data);
  if (bytes.length !== 32 || bytes.subarray(0, 12).some((b) => b !== 0)) {
    throw new Erc8004RpcError("invalid_response", "Return data is not an ABI-encoded address");
  }
  return `0x${bytes.subarray(12).toString("hex")}`;
}

function readAbiSize(bytes: Buffer, offset: number): number {
  if (offset + 32 > bytes.length) {
    throw new Erc8004RpcError("invalid_response", "ABI value is truncated");
  }
  const word = BigInt(`0x${bytes.subarray(offset, offset + 32).toString("hex")}`);
  if (word > BigInt(bytes.length)) {
    throw new Erc8004RpcError("invalid_response", "ABI value is out of bounds");
  }
  return Number(word);
}

/** Reads one dynamic ABI value: offset word, length word, data. */
function decodeDynamicResult(data: string): Buffer {
  const bytes = toReturnBytes(data);
  const start = readAbiSize(bytes, 0);
  const length = readAbiSize(bytes, start);
  if (start + 32 + length > bytes.length) {
    throw new Erc8004RpcError("invalid_response", "ABI value is truncated");
  }
  return bytes.subarray(start + 32, start + 32 + length);
}

/** Decodes a single ABI `bytes` return value into 0x-prefixed hex ("0x" when empty). */
export function decodeBytesResult(data: string): string {
  return `0x${decodeDynamicResult(data).toString("hex")}`;
}

/** Decodes a single ABI `string` return value, rejecting out-of-bounds lengths and invalid UTF-8. */
export function decodeStringResult(data: string): string {
  const bytes = decodeDynamicResult(data);
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (cause) {
    throw new Erc8004RpcError("invalid_response", "ABI string is not valid UTF-8", { cause });
  }
}

/** Reads a response body, or returns null once it exceeds `maxBytes`. */
export async function readBodyLimited(res: Response, maxBytes: number): Promise<Buffer | null> {
  const declared = Number(res.headers.get("content-length") ?? 0);
  if (declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    return null;
  }
  if (!res.body) {
    return Buffer.alloc(0);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      return Buffer.concat(chunks);
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
}

/** Runs `work` under a deadline that holds even if `work` ignores its abort signal. */
export async function withDeadline<T>(
  timeoutMs: number,
  onTimeout: () => Error,
  work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(onTimeout());
      controller.abort();
    }, timeoutMs);
  });
  try {
    return await Promise.race([work(controller.signal), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

function isRevert(error: Record<string, unknown>): boolean {
  // Geth reports code 3 for reverts with data; other nodes use a server code plus a revert message.
  const message = typeof error.message === "string" ? error.message : "";
  return error.code === 3 || /execution reverted|vm exception while processing transaction: revert/i.test(message);
}

/** Creates a `fetch`-backed JSON-RPC client limited to `eth_chainId`, `eth_blockNumber`, and `eth_call`. */
export function createErc8004RpcClient(options: Erc8004RpcClientOptions): Erc8004RpcClient {
  const endpoint = new URL(options.url);
  if (endpoint.protocol !== "https:" && endpoint.protocol !== "http:") {
    throw new TypeError("RPC url must use http or https");
  }
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? ERC8004_RPC_DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxResponseBytes ?? ERC8004_RPC_DEFAULT_MAX_RESPONSE_BYTES;
  let nextId = 1;

  async function send(method: string, params: unknown[], signal: AbortSignal): Promise<unknown> {
    const id = nextId++;
    let status: number;
    let raw: Buffer | null;
    try {
      const res = await fetchFn(endpoint.href, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        redirect: "error",
        signal,
      });
      status = res.status;
      raw = await readBodyLimited(res, maxBytes);
    } catch (cause) {
      throw new Erc8004RpcError("network", `${method} request failed`, { cause });
    }
    if (status < 200 || status > 299) {
      throw new Erc8004RpcError("http", `${method} returned HTTP ${status}`);
    }
    if (raw === null) {
      throw new Erc8004RpcError("invalid_response", `${method} response is too large`);
    }

    let body: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(raw.toString("utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new TypeError("not an object");
      }
      body = parsed as Record<string, unknown>;
    } catch (cause) {
      throw new Erc8004RpcError("invalid_response", `${method} returned invalid JSON`, { cause });
    }
    if (body.jsonrpc !== "2.0" || (body.id !== id && !(body.id === null && body.error))) {
      throw new Erc8004RpcError("invalid_response", `${method} returned a mismatched JSON-RPC envelope`);
    }
    if (body.error !== undefined && body.error !== null) {
      const error = typeof body.error === "object" ? (body.error as Record<string, unknown>) : {};
      if (method === "eth_call" && isRevert(error)) {
        throw new Erc8004RpcError("contract_revert", "Contract call reverted");
      }
      throw new Erc8004RpcError("json_rpc", `${method} failed with JSON-RPC code ${String(error.code)}`);
    }
    return body.result;
  }

  const request = (method: string, params: unknown[]): Promise<unknown> =>
    withDeadline(
      timeoutMs,
      () => new Erc8004RpcError("timeout", `${method} timed out after ${timeoutMs} ms`),
      (signal) => send(method, params, signal),
    );

  async function quantity(method: string): Promise<bigint> {
    const result = await request(method, []);
    if (typeof result !== "string" || !QUANTITY_RE.test(result)) {
      throw new Erc8004RpcError("invalid_response", `${method} did not return a hex quantity`);
    }
    return BigInt(result);
  }

  return {
    async getChainId() {
      const chainId = Number(await quantity("eth_chainId"));
      if (!Number.isSafeInteger(chainId)) {
        throw new Erc8004RpcError("invalid_response", "Chain id is out of range");
      }
      return chainId;
    },
    getBlockNumber: () => quantity("eth_blockNumber"),
    async call({ to, data, blockTag }) {
      const result = await request("eth_call", [{ to, data }, blockTag]);
      if (typeof result !== "string" || !HEX_DATA_RE.test(result)) {
        throw new Erc8004RpcError("invalid_response", "eth_call did not return hex data");
      }
      return result;
    },
  };
}
