/**
 * ERC-8004 on-chain verification example.
 * Runs offline against fixed mock responses: node examples/onchain-verify/demo.ts
 */
import assert from "node:assert/strict";
import {
  ERC8004_SELECTORS,
  buildRegistrationDocument,
  createErc8004RpcClient,
  resolveErc8004Registration,
  type Erc8004Resolution,
  type Erc8004Snapshot,
} from "../../src/index.ts";

const CONTRACT = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432";
const REGISTRY = `eip155:8453:${CONTRACT}`;
const CARD_URL = "https://concierge.example/.well-known/agent-card.json";
const DOCUMENT_URL = "https://concierge.example/registration.json";
const FIRST_OWNER = `0x${"11".repeat(20)}`;
const SECOND_OWNER = `0x${"22".repeat(20)}`;

const encodeAddress = (address: string): string => `0x${address.slice(2).padStart(64, "0")}`;
function encodeBytes(hex: string): string {
  const word = (n: number): string => n.toString(16).padStart(64, "0");
  return `0x${word(32)}${word(hex.length / 2)}${hex.padEnd(Math.ceil(hex.length / 64) * 64, "0")}`;
}

function mockRpc(owner: string, online = true): typeof fetch {
  return (async (_url: string | URL | Request, init?: RequestInit) => {
    if (!online) {
      return new Response("service unavailable", { status: 503 });
    }
    const { id, method, params } = JSON.parse(String(init?.body)) as {
      id: number;
      method: string;
      params: Array<{ data?: string }>;
    };
    const results: Record<string, string> = {
      eth_chainId: "0x2105",
      eth_blockNumber: "0x1312d00",
      [ERC8004_SELECTORS.ownerOf]: encodeAddress(owner),
      [ERC8004_SELECTORS.tokenURI]: encodeBytes(Buffer.from(DOCUMENT_URL, "utf8").toString("hex")),
      [ERC8004_SELECTORS.getMetadata]: encodeBytes(owner.slice(2)),
    };
    const key = method === "eth_call" ? (params[0]?.data ?? "").slice(0, 10) : method;
    return Response.json({ jsonrpc: "2.0", id, result: results[key] });
  }) as typeof fetch;
}

function print(title: string, result: Erc8004Resolution): void {
  console.log(`\n${title}`);
  console.log(`  status: ${result.status} (${result.ok ? "ACCEPTED" : "REJECTED"})`);
  console.log(`  reapprovalRequired: ${result.reapprovalRequired}`);
  console.log(`  errorCategory: ${result.errorCategory ?? "none"}`);
  console.log(`  block: ${result.blockNumber ?? "unknown"}, owner: ${result.owner ?? "unknown"}`);
  if (result.detail) {
    console.log(`  detail: ${result.detail}`);
  }
}

async function runOfflineDemo(): Promise<void> {
  const document = buildRegistrationDocument({
    name: "Harbour Concierge",
    description: "Reservation confirmations.",
    cardUrl: CARD_URL,
    agentId: 42,
    agentRegistry: REGISTRY,
  });
  const verify = (rpcFetch: typeof fetch, previousSnapshot?: Erc8004Snapshot): Promise<Erc8004Resolution> =>
    resolveErc8004Registration(
      { agentId: 42, agentRegistry: REGISTRY, cardUrl: CARD_URL, previousSnapshot },
      {
        chains: [
          {
            chainId: 8453,
            registries: [CONTRACT],
            rpc: createErc8004RpcClient({ url: "https://rpc.example", fetchFn: rpcFetch }),
          },
        ],
        document: {
          lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
          fetchFn: async () => Response.json(document),
        },
      },
    );

  console.log("Offline mode: fixed mock RPC, DNS, and document responses.");

  const valid = await verify(mockRpc(FIRST_OWNER));
  print("1. Valid registration", valid);
  assert.equal(valid.ok, true);

  const approved: Erc8004Snapshot = {
    owner: valid.owner!,
    tokenUri: valid.tokenUri!,
    documentHash: valid.documentHash!,
  };
  const transferred = await verify(mockRpc(SECOND_OWNER), approved);
  print("2. Same agentId after an ownership transfer", transferred);
  assert.equal(transferred.status, "owner_changed");
  assert.equal(transferred.reapprovalRequired, true);

  const unavailable = await verify(mockRpc(FIRST_OWNER, false), approved);
  print("3. RPC outage", unavailable);
  assert.equal(unavailable.status, "rpc_error");
  assert.equal(unavailable.ok, false);
}

await runOfflineDemo();
