import assert from "node:assert/strict";
import net, { type AddressInfo } from "node:net";
import { test } from "node:test";
import {
  ERC8004_SELECTORS,
  Erc8004RpcError,
  buildRegistrationDocument,
  createErc8004RpcClient,
  decodeAddressResult,
  decodeBytesResult,
  decodeStringResult,
  encodeGetMetadataCall,
  encodeUint256Call,
  fetchRegistrationDocument,
  isPublicIpAddress,
  normalizeAgentId,
  pinnedHttpsFetch,
  resolveErc8004Registration,
  verifyPomiIssuedPassportOnChain,
  type DocumentFetch,
  type Erc8004Resolution,
  type Erc8004Snapshot,
  type RegistrationFetchOptions,
} from "../src/index.ts";

const CONTRACT = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";
const REGISTRY = `eip155:8453:${CONTRACT}`;
const CARD_URL = "https://concierge.example/.well-known/agent-card.json";
const DOC_URL = "https://registration.example/agent.json";
const OWNER = `0x${"11".repeat(20)}`;
const OTHER_OWNER = `0x${"22".repeat(20)}`;
const WALLET = `0x${"33".repeat(20)}`;
const PUBLIC_IP = { address: "93.184.216.34", family: 4 };
const BLOCK_HEX = "0x1234567";
const ISSUER_URI = "https://pomi.to/.well-known/acorn-passport.json";
// Fixed ABI tail of getMetadata(uint256,"agentWallet"): offset 0x40, length 11, right-padded key.
const AGENT_WALLET_KEY_ABI =
  "0000000000000000000000000000000000000000000000000000000000000040" +
  "000000000000000000000000000000000000000000000000000000000000000b" +
  "6167656e7457616c6c6574000000000000000000000000000000000000000000";

const DOC = buildRegistrationDocument({
  name: "Harbour Concierge",
  description: "Table confirmations",
  cardUrl: CARD_URL,
  agentId: 42,
  agentRegistry: REGISTRY,
});

/** Test-only Keccak-256 (original 0x01 padding, unlike the FIPS-202 SHA3-256 in node:crypto). */
function keccak256(input: Buffer): string {
  const mask = (1n << 64n) - 1n;
  const rotl = (v: bigint, n: number): bigint => (n === 0 ? v : ((v << BigInt(n)) | (v >> BigInt(64 - n))) & mask);
  const rate = 136;
  const padded = Buffer.alloc((Math.floor(input.length / rate) + 1) * rate);
  input.copy(padded);
  padded[input.length]! ^= 0x01;
  padded[padded.length - 1]! ^= 0x80;
  const s = new Array<bigint>(25).fill(0n);

  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < rate / 8; i += 1) s[i]! ^= padded.readBigUInt64LE(offset + i * 8);
    let lfsr = 1;
    for (let round = 0; round < 24; round += 1) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x]! ^ s[x + 5]! ^ s[x + 10]! ^ s[x + 15]! ^ s[x + 20]!);
      for (let i = 0; i < 25; i += 1) s[i]! ^= c[(i + 4) % 5]! ^ rotl(c[(i + 1) % 5]!, 1);
      let x = 1;
      let y = 0;
      let current = s[1]!;
      for (let t = 0; t < 24; t += 1) {
        [x, y] = [y, (2 * x + 3 * y) % 5];
        const next = s[x + 5 * y]!;
        s[x + 5 * y] = rotl(current, (((t + 1) * (t + 2)) / 2) % 64);
        current = next;
      }
      for (let row = 0; row < 25; row += 5) {
        const r = s.slice(row, row + 5);
        for (let i = 0; i < 5; i += 1) s[row + i] = r[i]! ^ (~r[(i + 1) % 5]! & mask & r[(i + 2) % 5]!);
      }
      for (let j = 0; j <= 6; j += 1) {
        if (lfsr & 1) s[0]! ^= 1n << BigInt(2 ** j - 1);
        lfsr = lfsr & 0x80 ? ((lfsr << 1) ^ 0x171) & 0xff : lfsr << 1;
      }
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i += 1) out.writeBigUInt64LE(s[i]!, i * 8);
  return out.toString("hex");
}

const word = (value: bigint | number): string => BigInt(value).toString(16).padStart(64, "0");
const abiAddress = (address: string): string => `0x${address.slice(2).padStart(64, "0")}`;
function abiBytes(hex: string): string {
  const body = hex.slice(2);
  return `0x${word(32)}${word(body.length / 2)}${body.padEnd(Math.ceil(body.length / 64) * 64, "0")}`;
}
const abiString = (text: string): string => abiBytes(`0x${Buffer.from(text, "utf8").toString("hex")}`);

interface RpcCall {
  method: string;
  params: unknown[];
}

interface MockChain {
  chainId?: string;
  owner?: string;
  tokenUri?: string;
  /** Raw agentWallet metadata bytes. */
  metadata?: string;
  /** getAgentWallet result, read only by the cross-check. */
  getterWallet?: string;
  /** Overrides the JSON-RPC reply for a method or selector. Return undefined for the default. */
  intercept?: (call: RpcCall, selector: string) => Record<string, unknown> | Response | undefined;
}

function mockRpcFetch(chain: MockChain, calls: RpcCall[] = []): typeof fetch {
  return (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as RpcCall & { id: number };
    calls.push({ method: body.method, params: body.params });
    const data = (body.params[0] as { data?: string } | undefined)?.data ?? "";
    const selector = data.slice(0, 10);
    const intercepted = chain.intercept?.(body, selector);
    if (intercepted instanceof Response) return intercepted;
    const results: Record<string, string> = {
      eth_chainId: chain.chainId ?? "0x2105",
      eth_blockNumber: BLOCK_HEX,
      [ERC8004_SELECTORS.ownerOf]: abiAddress(chain.owner ?? OWNER),
      [ERC8004_SELECTORS.tokenURI]: abiString(chain.tokenUri ?? DOC_URL),
      [ERC8004_SELECTORS.getAgentWallet]: abiAddress(chain.getterWallet ?? WALLET),
      [ERC8004_SELECTORS.getMetadata]: abiBytes(chain.metadata ?? WALLET),
    };
    const reply = intercepted ?? { result: results[body.method === "eth_call" ? selector : body.method] };
    return Response.json({ jsonrpc: "2.0", id: body.id, ...reply });
  }) as typeof fetch;
}

const serve =
  (document: unknown): DocumentFetch =>
  async () =>
    Response.json(document);

async function resolve(
  options: {
    chain?: MockChain;
    calls?: RpcCall[];
    document?: RegistrationFetchOptions;
    snapshot?: Erc8004Snapshot;
    agentId?: string | number;
    registry?: string;
    cardUrl?: string;
    crossCheck?: boolean;
  } = {},
): Promise<Erc8004Resolution> {
  const rpc = createErc8004RpcClient({
    url: "https://rpc.example",
    timeoutMs: 100,
    fetchFn: mockRpcFetch(options.chain ?? {}, options.calls),
  });
  return resolveErc8004Registration(
    {
      agentId: options.agentId ?? 42,
      agentRegistry: options.registry ?? REGISTRY,
      cardUrl: options.cardUrl ?? CARD_URL,
      previousSnapshot: options.snapshot,
    },
    {
      chains: [{ chainId: 8453, registries: [CONTRACT], rpc }],
      document: { lookupFn: async () => [PUBLIC_IP], fetchFn: serve(DOC), ...options.document },
      crossCheckAgentWallet: options.crossCheck,
    },
  );
}

function verifyPassport(
  chain: MockChain,
  options: { calls?: RpcCall[]; snapshot?: Erc8004Snapshot; crossCheck?: boolean; issuerOwner?: string } = {},
): Promise<Erc8004Resolution> {
  const defaults: MockChain = { tokenUri: ISSUER_URI, metadata: OWNER, getterWallet: OWNER };
  return verifyPomiIssuedPassportOnChain(
    {
      agentId: 42,
      issuerOwner: options.issuerOwner ?? OWNER,
      expectedIssuerUri: ISSUER_URI,
      previousSnapshot: options.snapshot,
    },
    {
      rpc: createErc8004RpcClient({
        url: "https://rpc.example",
        timeoutMs: 100,
        fetchFn: mockRpcFetch({ ...defaults, ...chain }, options.calls),
      }),
      crossCheckAgentWallet: options.crossCheck,
    },
  );
}

function assertRejected(
  result: Erc8004Resolution,
  status: string,
  category: string,
  reapproval = false,
  code = status,
): void {
  assert.equal(result.code, code);
  assert.equal(result.status, status, result.detail ?? "");
  assert.equal(result.ok, false);
  assert.equal(result.errorCategory, category);
  assert.equal(result.reapprovalRequired, reapproval);
}

test("ERC-8004 selectors equal the first four bytes of an independently computed Keccak-256", () => {
  // Published known-answer vectors prove the hash itself first.
  assert.equal(keccak256(Buffer.alloc(0)), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256(Buffer.from("abc")), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(
    keccak256(Buffer.from("Transfer(address,address,uint256)")),
    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
  );
  const selector = (signature: string): string => `0x${keccak256(Buffer.from(signature)).slice(0, 8)}`;
  assert.equal(ERC8004_SELECTORS.ownerOf, selector("ownerOf(uint256)"));
  assert.equal(ERC8004_SELECTORS.tokenURI, selector("tokenURI(uint256)"));
  assert.equal(ERC8004_SELECTORS.getMetadata, selector("getMetadata(uint256,string)"));
  assert.equal(ERC8004_SELECTORS.getAgentWallet, selector("getAgentWallet(uint256)"));
});

test("ABI codec encodes uint256 bounds and rejects malformed return data", () => {
  const max = (1n << 256n) - 1n;
  assert.equal(encodeUint256Call("0x6352211e", 42), `0x6352211e${word(42)}`);
  assert.equal(encodeUint256Call("0x6352211e", max), `0x6352211e${"f".repeat(64)}`);
  assert.equal(normalizeAgentId(max + 1n), null);
  assert.equal(normalizeAgentId("-1"), null);
  assert.equal(normalizeAgentId(2 ** 53), null);
  assert.throws(() => encodeUint256Call("0x6352211e", "0x2a"), TypeError);

  assert.equal(decodeAddressResult(abiAddress(OWNER)), OWNER);
  assert.equal(decodeStringResult(abiString("data:,{\"a\":\"\uD55C\"}")), "data:,{\"a\":\"\uD55C\"}");
  assert.equal(decodeStringResult(abiString("")), "");
  assert.equal(encodeGetMetadataCall(42, "agentWallet"), `0xcb4799f2${word(42)}${AGENT_WALLET_KEY_ABI}`);
  assert.equal(decodeBytesResult(abiBytes(WALLET)), WALLET);
  assert.equal(decodeBytesResult(abiBytes("0x")), "0x");
  for (const bad of ["0x", `0x${"f".repeat(64)}`, `${abiAddress(OWNER)}00`]) {
    assert.throws(() => decodeAddressResult(bad), Erc8004RpcError);
  }
  for (const bad of ["0x", `0x${word(32)}`, `0x${word(32)}${word(5)}`, `0x${"f".repeat(64)}`, `0x${word(32)}${word(1)}ff`]) {
    assert.throws(() => decodeStringResult(bad), Erc8004RpcError);
  }
  for (const bad of ["0x", `0x${word(32)}`, `0x${word(32)}${word(20)}`, `0x${"f".repeat(64)}`]) {
    assert.throws(() => decodeBytesResult(bad), Erc8004RpcError);
  }
});

test("valid https resolution returns full evidence with all reads pinned to one block", async () => {
  const calls: RpcCall[] = [];
  const result = await resolve({ calls });
  assert.equal(result.ok, true, result.detail ?? "");
  assert.deepEqual(
    { ...result, documentHash: null },
    {
      ok: true,
      code: "",
      chainId: 8453,
      registry: REGISTRY,
      agentId: "42",
      blockNumber: Number(BLOCK_HEX),
      owner: OWNER,
      tokenUri: DOC_URL,
      agentWalletMetadataHex: WALLET,
      agentWallet: WALLET,
      documentHash: null,
      status: "valid",
      reapprovalRequired: false,
      errorCategory: null,
      detail: null,
    },
  );
  assert.match(result.documentHash ?? "", /^sha256:[0-9a-f]{64}$/);

  const ethCalls = calls.filter((c) => c.method === "eth_call");
  assert.equal(ethCalls.length, 3);
  assert.deepEqual(new Set(ethCalls.map((c) => c.params[1])), new Set([BLOCK_HEX]));
  assert.deepEqual(
    ethCalls.map((c) => c.params[0]),
    [
      { to: CONTRACT, data: `0x6352211e${word(42)}` },
      { to: CONTRACT, data: `0xc87b56dd${word(42)}` },
      { to: CONTRACT, data: `0xcb4799f2${word(42)}${AGENT_WALLET_KEY_ABI}` },
    ],
  );
  assert.equal(calls.filter((c) => c.method === "eth_blockNumber").length, 1);
});

test("data URIs resolve from base64, percent-encoded, and raw UTF-8 JSON without network access", async () => {
  const json = JSON.stringify({ ...DOC, description: "100% \uD55C\uAE00" });
  const noNetwork: RegistrationFetchOptions = {
    lookupFn: () => assert.fail("DNS must not be used"),
    fetchFn: () => assert.fail("fetch must not be used"),
  };
  for (const tokenUri of [
    `data:application/json;base64,${Buffer.from(json).toString("base64")}`,
    `data:application/json;charset=utf-8,${encodeURIComponent(json)}`,
    `data:application/json;utf8,${json}`,
  ]) {
    const result = await resolve({ chain: { tokenUri }, document: noNetwork });
    assert.equal(result.status, "valid", result.detail ?? "");
  }
  for (const tokenUri of ["data:application/json", "data:application/json;base64,@@@", "data:application/json,not-json"]) {
    assertRejected(await resolve({ chain: { tokenUri }, document: noNetwork }), "document_fetch_error", "document");
  }
});

test("token_not_found covers reverts and zero owners", async () => {
  const revert = { error: { code: 3, message: "execution reverted", data: `0x7e273289${word(42)}` } };
  const reverted = await resolve({
    chain: { intercept: (_c, s) => (s === ERC8004_SELECTORS.ownerOf ? revert : undefined) },
  });
  assertRejected(reverted, "token_not_found", "identity");
  const serverCode = await resolve({
    chain: { intercept: (c) => (c.method === "eth_call" ? { error: { code: -32000, message: "execution reverted" } } : undefined) },
  });
  assertRejected(serverCode, "token_not_found", "identity");
  assertRejected(await resolve({ chain: { owner: `0x${"0".repeat(40)}` } }), "token_not_found", "identity");
});

test("wrong chains, unlisted registries, and malformed input stop before contract reads", async () => {
  const calls: RpcCall[] = [];
  assertRejected(await resolve({ calls, chain: { chainId: "0x1" } }), "wrong_chain", "policy");
  assert.deepEqual(calls.map((c) => c.method), ["eth_chainId"]);

  calls.length = 0;
  for (const registry of [`eip155:8453:0x${"9".repeat(40)}`, `eip155:1:${CONTRACT}`]) {
    assertRejected(await resolve({ calls, registry }), "disallowed_registry", "policy");
  }
  assertRejected(await resolve({ calls, agentId: "abc" }), "invalid_request", "request");
  assertRejected(await resolve({ calls, registry: "solana:1:abc" }), "invalid_request", "request");
  assertRejected(await resolve({ calls, cardUrl: "http://concierge.example/card" }), "invalid_request", "request");
  assert.equal(calls.length, 0);
});

test("inactive documents and empty registrations are rejected explicitly", async () => {
  const withDoc = (document: unknown) => resolve({ document: { fetchFn: serve(document) } });
  assertRejected(await withDoc({ ...DOC, active: false }), "inactive_document", "identity");
  const { registrations: _omitted, ...missing } = DOC;
  for (const document of [{ ...DOC, registrations: [] }, { ...DOC, registrations: [null] }, { ...DOC, registrations: [[]] }, missing, null, "text"]) {
    assertRejected(await withDoc(document), "empty_registrations", "identity");
  }
});

test("owner, URI, and document changes require re-approval", async () => {
  const approved = await resolve();
  assert.equal(approved.ok, true);
  const snapshot: Erc8004Snapshot = {
    owner: OWNER.toUpperCase().replace("0X", "0x"),
    tokenUri: DOC_URL,
    documentHash: approved.documentHash ?? "",
  };
  assert.equal((await resolve({ snapshot })).status, "valid");

  const untouched: RegistrationFetchOptions = { fetchFn: () => assert.fail("changed identity must not be fetched") };
  const ownerChanged = await resolve({ snapshot, chain: { owner: OTHER_OWNER }, document: untouched });
  assertRejected(ownerChanged, "owner_changed", "change", true);
  assert.equal(ownerChanged.owner, OTHER_OWNER);

  const tokenUri = "https://registration.example/v2.json";
  assertRejected(await resolve({ snapshot, chain: { tokenUri }, document: untouched }), "uri_changed", "change", true);

  const edited = await resolve({ snapshot, document: { fetchFn: serve({ ...DOC, description: "Edited" }) } });
  assertRejected(edited, "document_changed", "change", true);
});

test("rpc_error and identity_mismatch are distinct and both fail", async () => {
  const onCall = (reply: () => Record<string, unknown> | Response): MockChain => ({
    intercept: (c) => (c.method === "eth_call" ? reply() : undefined),
  });
  const failures: MockChain[] = [
    onCall(() => new Response("unavailable", { status: 503 })),
    onCall(() => new Response("not json")),
    onCall(() => ({ error: { code: -32005, message: "rate limited" } })),
    onCall(() => ({ error: { code: -32000, message: "header not found" } })),
    onCall(() => ({ result: "0x" })),
    onCall(() => ({ id: 999_999, result: "0x" })),
    { intercept: () => { throw new TypeError("connection refused"); } },
    // A transport failure wins over a revert, because the overall answer is incomplete.
    {
      intercept: (_c, s) => {
        if (s === ERC8004_SELECTORS.ownerOf) return { error: { code: 3, message: "execution reverted" } };
        return s === ERC8004_SELECTORS.tokenURI ? new Response("", { status: 502 }) : undefined;
      },
    },
  ];
  for (const chain of failures) assertRejected(await resolve({ chain }), "rpc_error", "rpc");

  const mismatch = await resolve({ cardUrl: "https://impostor.example/.well-known/agent-card.json" });
  assertRejected(mismatch, "identity_mismatch", "identity");
  const otherAgent = await resolve({ agentId: 43 });
  assertRejected(otherAgent, "identity_mismatch", "identity");
});

test("agentWallet metadata is exposed raw, and the optional getter cross-check fails closed", async () => {
  const cleared = await resolve({ chain: { metadata: "0x" } });
  assert.equal(cleared.ok, true, cleared.detail ?? "");
  assert.equal(cleared.agentWalletMetadataHex, "0x");
  assert.equal(cleared.agentWallet, `0x${"0".repeat(40)}`);

  const malformed = await resolve({ chain: { metadata: "0x1234" } });
  assertRejected(malformed, "identity_mismatch", "identity", false, "agent_wallet_mismatch");
  assert.equal(malformed.agentWalletMetadataHex, "0x1234");
  assert.equal(malformed.agentWallet, null);

  const calls: RpcCall[] = [];
  assert.equal((await resolve({ calls, crossCheck: true })).ok, true);
  const ethCalls = calls.filter((c) => c.method === "eth_call");
  assert.equal(ethCalls.length, 4);
  assert.deepEqual(new Set(ethCalls.map((c) => c.params[1])), new Set([BLOCK_HEX]));
  assert.deepEqual(ethCalls[3]?.params[0], { to: CONTRACT, data: `0x00339509${word(42)}` });

  const zero = `0x${"0".repeat(40)}`;
  assert.equal((await resolve({ crossCheck: true, chain: { metadata: "0x", getterWallet: zero } })).ok, true);
  const conflict = await resolve({ crossCheck: true, chain: { getterWallet: OTHER_OWNER } });
  assertRejected(conflict, "identity_mismatch", "identity", false, "agent_wallet_mismatch");
  const outage = await resolve({
    crossCheck: true,
    chain: { intercept: (_c, s) => (s === ERC8004_SELECTORS.getAgentWallet ? new Response("", { status: 503 }) : undefined) },
  });
  assertRejected(outage, "rpc_error", "rpc");
});

test("verifyPomiIssuedPassportOnChain passes pinned reads to the 3-way issuer check", async () => {
  const calls: RpcCall[] = [];
  const valid = await verifyPassport({}, { calls });
  assert.equal(valid.ok, true, valid.detail ?? "");
  assert.equal(valid.code, "");
  assert.equal(valid.status, "valid");
  assert.equal(valid.blockNumber, Number(BLOCK_HEX));
  assert.equal(valid.registry, REGISTRY);
  assert.equal(valid.agentWalletMetadataHex, OWNER);
  assert.equal(valid.documentHash, null);
  const ethCalls = calls.filter((c) => c.method === "eth_call");
  assert.deepEqual(ethCalls, [
    { method: "eth_call", params: [{ to: CONTRACT, data: `0x6352211e${word(42)}` }, BLOCK_HEX] },
    { method: "eth_call", params: [{ to: CONTRACT, data: `0xc87b56dd${word(42)}` }, BLOCK_HEX] },
    { method: "eth_call", params: [{ to: CONTRACT, data: `0xcb4799f2${word(42)}${AGENT_WALLET_KEY_ABI}` }, BLOCK_HEX] },
  ]);

  const mismatches: [MockChain, string][] = [
    [{ owner: OTHER_OWNER }, "owner_mismatch"],
    [{ tokenUri: "https://impostor.example/acorn-passport.json" }, "uri_mismatch"],
    [{ tokenUri: "data:application/json,{}" }, "invalid_uri"],
    [{ metadata: OTHER_OWNER }, "agent_wallet_mismatch"],
    [{ metadata: "0x1234" }, "agent_wallet_mismatch"],
    // Gifted token: owner and URI match, but the transfer cleared agentWallet.
    [{ metadata: "0x" }, "agent_wallet_mismatch"],
  ];
  for (const [chain, code] of mismatches) {
    assertRejected(await verifyPassport(chain), "identity_mismatch", "identity", false, code);
  }
  const badIssuer = await verifyPassport({}, { issuerOwner: "0x1234" });
  assertRejected(badIssuer, "identity_mismatch", "identity", false, "invalid_owner");
  assert.equal((await verifyPassport({}, { crossCheck: true })).ok, true);
  const conflict = await verifyPassport({ getterWallet: OTHER_OWNER }, { crossCheck: true });
  assertRejected(conflict, "identity_mismatch", "identity", false, "agent_wallet_mismatch");
});

test("verifyPomiIssuedPassportOnChain separates outages, missing tokens, and approved-state changes", async () => {
  for (const selector of [ERC8004_SELECTORS.ownerOf, ERC8004_SELECTORS.tokenURI, ERC8004_SELECTORS.getMetadata]) {
    const outage = await verifyPassport({
      // The owner also mismatches, but an incomplete read must never be reported as forgery.
      owner: OTHER_OWNER,
      intercept: (_c, s) => (s === selector ? new Response("", { status: 503 }) : undefined),
    });
    assertRejected(outage, "rpc_error", "rpc");
    assert.equal(outage.owner, null);
  }
  const reverted = await verifyPassport({
    intercept: (_c, s) =>
      s === ERC8004_SELECTORS.ownerOf ? { error: { code: 3, message: "execution reverted" } } : undefined,
  });
  assertRejected(reverted, "token_not_found", "identity");
  assertRejected(await verifyPassport({ chainId: "0x1" }), "wrong_chain", "policy");

  const snapshot: Erc8004Snapshot = { owner: OWNER, tokenUri: ISSUER_URI };
  assert.equal((await verifyPassport({}, { snapshot })).ok, true);
  assertRejected(await verifyPassport({ owner: OTHER_OWNER }, { snapshot }), "owner_changed", "change", true);
  assertRejected(await verifyPassport({ tokenUri: DOC_URL }, { snapshot }), "uri_changed", "change", true);
});

for (const [entryPoint, tokenUri, wallet] of [
  ["resolveErc8004Registration", DOC_URL, WALLET],
  ["verifyPomiIssuedPassportOnChain", ISSUER_URI, OWNER],
] as const) {
  test(`${entryPoint} distinguishes optional getAgentWallet reverts from missing tokens and outages`, async () => {
    const read = (chain: MockChain, crossCheck = true, calls: RpcCall[] = []) =>
      entryPoint === "resolveErc8004Registration"
        ? resolve({ chain, crossCheck, calls })
        : verifyPassport(chain, { crossCheck, calls });
    const revert = { error: { code: 3, message: "execution reverted" } };
    const getter = ERC8004_SELECTORS.getAgentWallet;
    const getterReverts: MockChain = { intercept: (_c, s) => (s === getter ? revert : undefined) };

    const unsupported = await read(getterReverts);
    assertRejected(unsupported, "agent_wallet_unsupported", "policy");
    assert.match(unsupported.detail ?? "", /reverted on getAgentWallet.*may be unimplemented/);
    assert.equal(unsupported.owner, OWNER);
    assert.equal(unsupported.tokenUri, tokenUri);
    assert.equal(unsupported.agentWalletMetadataHex, wallet);
    assert.equal(unsupported.agentWallet, wallet);
    assert.equal(unsupported.documentHash, null);

    for (const selectors of [
      [ERC8004_SELECTORS.ownerOf],
      [ERC8004_SELECTORS.tokenURI],
      [ERC8004_SELECTORS.getMetadata, getter],
    ]) {
      const missing = await read({ intercept: (_c, s) => (selectors.some((selector) => selector === s) ? revert : undefined) });
      assertRejected(missing, "token_not_found", "identity");
      assert.equal(missing.detail, "Registry reverted for this agentId");
    }
    const zeroOwner = await read({ ...getterReverts, owner: `0x${"0".repeat(40)}` });
    assertRejected(zeroOwner, "token_not_found", "identity");
    assert.equal(zeroOwner.detail, "Token has no owner");

    for (const ownerReverts of [false, true]) {
      const outage = await read({
        intercept: (_c, s) => {
          if (s === getter) return new Response("", { status: 503 });
          return ownerReverts && s === ERC8004_SELECTORS.ownerOf ? revert : undefined;
        },
      });
      assertRejected(outage, "rpc_error", "rpc");
    }

    const calls: RpcCall[] = [];
    const withoutCrossCheck = await read(getterReverts, false, calls);
    assert.equal(withoutCrossCheck.status, "valid", withoutCrossCheck.detail ?? "");
    assert.equal(withoutCrossCheck.ok, true);
    assert.equal(calls.filter((c) => c.method === "eth_call").length, 3);
    assert.ok(!calls.some((c) => (c.params[0] as { data?: string } | undefined)?.data?.startsWith(getter)));
  });
}

test("RPC deadline holds for a fetch that never settles, and injected clients fail closed", async () => {
  const client = createErc8004RpcClient({
    url: "https://rpc.example",
    timeoutMs: 20,
    fetchFn: () => new Promise<Response>(() => {}),
  });
  await assert.rejects(client.getChainId(), (e: unknown) => e instanceof Erc8004RpcError && e.kind === "timeout");
  assert.throws(() => createErc8004RpcClient({ url: "file:///etc/passwd" }), TypeError);

  const custom = await resolveErc8004Registration(
    { agentId: 42, agentRegistry: REGISTRY, cardUrl: CARD_URL },
    {
      chains: [
        {
          chainId: 8453,
          registries: [CONTRACT],
          rpc: {
            getChainId: async () => 8453,
            getBlockNumber: async () => 1n,
            call: async () => { throw new Error("unclassified library error"); },
          },
        },
      ],
    },
  );
  assertRejected(custom, "rpc_error", "rpc");
});

test("address policy accepts only global unicast IPs", async () => {
  for (const ip of [
    "127.0.0.1", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "::", "::1", "fc00::1", "fd12::1", "fe80::1",
    "ff02::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "::127.0.0.1", "64:ff9b::7f00:1", "2001:db8::1", "2002:7f00:1::",
    "not-an-ip",
  ]) {
    assert.equal(await isPublicIpAddress(ip), false, ip);
  }
  for (const ip of ["93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111"]) {
    assert.equal(await isPublicIpAddress(ip), true, ip);
  }
});

test("SSRF protection blocks literals, DNS answers, schemes, credentials, and redirects", async () => {
  const noFetch: DocumentFetch = () => assert.fail("blocked targets must not be contacted");
  for (const host of [
    "127.0.0.1", "10.0.0.1", "169.254.169.254", "2130706433", "0x7f.1", "[::1]", "[fc00::1]", "[::ffff:127.0.0.1]",
  ]) {
    const result = await resolve({ chain: { tokenUri: `https://${host}/doc` }, document: { fetchFn: noFetch } });
    assertRejected(result, "ssrf_blocked", "policy");
  }
  for (const address of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1", "::ffff:127.0.0.1"]) {
    const lookupFn = async () => [PUBLIC_IP, { address, family: net.isIP(address) }];
    assertRejected(await resolve({ document: { lookupFn, fetchFn: noFetch } }), "ssrf_blocked", "policy");
  }
  for (const tokenUri of ["http://registration.example/a", "ftp://registration.example/a", "ipfs://cid", "https://u:p@registration.example/a", "https://registration.example:8443/a"]) {
    assertRejected(await resolve({ chain: { tokenUri }, document: { fetchFn: noFetch } }), "ssrf_blocked", "policy");
  }
  for (const location of ["https://10.0.0.1/doc", "https://[::1]/doc", "http://registration.example/doc", "https://registration.example:8443/doc", "data:application/json,{}"]) {
    let requests = 0;
    const fetchFn: DocumentFetch = async () => {
      requests += 1;
      return new Response(null, { status: 302, headers: { location } });
    };
    assertRejected(await resolve({ document: { fetchFn } }), "ssrf_blocked", "policy");
    assert.equal(requests, 1, "the redirect target must never be contacted");
  }
  // A public hostname that redirects to another hostname has its DNS checked again.
  const lookupFn = async (host: string) => [host === "internal.example" ? { address: "10.0.0.1", family: 4 } : PUBLIC_IP];
  const fetchFn: DocumentFetch = async () =>
    new Response(null, { status: 307, headers: { location: "https://internal.example/doc" } });
  assertRejected(await resolve({ document: { lookupFn, fetchFn } }), "ssrf_blocked", "policy");
});

test("document retrieval enforces timeout, size, redirect, and status limits", async () => {
  const lookupFn = async () => [PUBLIC_IP];
  const expectError = async (options: RegistrationFetchOptions, detail: RegExp, uri = DOC_URL) => {
    const result = await fetchRegistrationDocument(uri, { lookupFn, ...options });
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.code, "document_fetch_error");
      assert.match(result.detail, detail);
    }
  };
  const never = () => new Promise<never>(() => {});
  await expectError({ timeoutMs: 20, fetchFn: never }, /timed out/);
  await expectError({ timeoutMs: 20, lookupFn: never }, /timed out/);
  await expectError({ timeoutMs: 20, fetchFn: async () => new Response(new ReadableStream()) }, /timed out/);

  const chunked: DocumentFetch = async () =>
    new Response(new ReadableStream({ pull: (controller) => controller.enqueue(new Uint8Array(1_024)) }));
  await expectError({ fetchFn: chunked }, /exceeds 262144 bytes/);
  await expectError({ maxBytes: 8, fetchFn: async () => new Response("{}", { headers: { "content-length": "9" } }) }, /exceeds 8/);
  await expectError({ maxBytes: 8 }, /exceeds 8/, "data:application/json,[1,2,3,4,5]");
  await expectError({ maxBytes: 8 }, /exceeds 8/, `data:application/json,${"1".repeat(100)}`);

  let hops = 0;
  const redirecting = (total: number): DocumentFetch => async () =>
    hops++ < total ? new Response(null, { status: 302, headers: { location: `/hop${hops}` } }) : Response.json(DOC);
  assert.equal((await fetchRegistrationDocument(DOC_URL, { lookupFn, fetchFn: redirecting(3) })).ok, true);
  hops = 0;
  await expectError({ fetchFn: redirecting(4) }, /More than 3 redirects/);
  assert.equal(hops, 4);

  await expectError({ fetchFn: async () => new Response("", { status: 404 }) }, /HTTP 404/);
  await expectError({ lookupFn: async () => [] }, /No DNS records/);
  await expectError({ lookupFn: async () => { throw new Error("ENOTFOUND"); } }, /DNS lookup failed/);
  await expectError({}, /empty or malformed/, "");
});

test("the default HTTPS transport connects to the validated address instead of resolving DNS again", async () => {
  // The loopback listener stands in for a validated address. The .example hostname never resolves publicly.
  const server = net.createServer();
  const firstBytes = new Promise<Buffer>((done) => {
    server.on("connection", (socket) => {
      socket.on("error", () => undefined);
      socket.once("data", (chunk) => {
        done(chunk);
        socket.destroy();
      });
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  try {
    await assert.rejects(
      pinnedHttpsFetch(`https://registration.example:${port}/doc`, {
        method: "GET",
        headers: {},
        redirect: "manual",
        signal: AbortSignal.timeout(2_000),
        addresses: [{ address: "127.0.0.1", family: 4 }],
      }),
    );
    const hello = await firstBytes;
    assert.equal(hello[0], 0x16, "expected a TLS handshake record");
    assert.ok(hello.includes("registration.example"), "certificate checks must keep the original hostname (SNI)");
  } finally {
    await new Promise<void>((done) => server.close(() => done()));
  }
});
