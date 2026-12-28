import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BASE_MAINNET_CHAIN_ID,
  BASE_MAINNET_ERC8004_REGISTRY,
  ERC8004_REGISTRATION_TYPE,
  buildRegistrationDocument,
  parseAgentRegistry,
  verifyBidirectionalRegistration,
  verifyPomiIssuedPassport,
} from "../src/erc8004.ts";

const REGISTRY = "eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432";
const CARD_URL = "https://concierge.example/.well-known/agent-card.json";

test("parseAgentRegistry validates CAIP-10 EVM registry strings and normalizes case", () => {
  const parsed = parseAgentRegistry(REGISTRY);
  assert.deepEqual(parsed, {
    chainId: 8453,
    contract: "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432",
    normalized: "eip155:8453:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432",
  });
  assert.equal(parseAgentRegistry("eip155:0:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"), null);
  assert.equal(parseAgentRegistry("solana:mainnet:abc"), null);
  assert.equal(parseAgentRegistry("eip155:8453:0x1234"), null);
});

test("verifyBidirectionalRegistration closes the circle between card URL and on-chain registration file", () => {
  const doc = buildRegistrationDocument({
    name: "Harbour Concierge",
    description: "Table confirmations",
    cardUrl: CARD_URL,
    agentId: 77,
    agentRegistry: REGISTRY,
  });
  assert.equal(doc.type, ERC8004_REGISTRATION_TYPE);

  // Matching card URL + matching registration passes
  assert.equal(
    verifyBidirectionalRegistration({
      registrationDoc: doc,
      agentId: "77",
      agentRegistry: REGISTRY.toLowerCase(),
      cardUrl: CARD_URL,
    }),
    true,
  );

  // Wrong card URL fails
  assert.equal(
    verifyBidirectionalRegistration({
      registrationDoc: doc,
      agentId: 77,
      agentRegistry: REGISTRY,
      cardUrl: "https://impostor.example/.well-known/agent-card.json",
    }),
    false,
  );

  // Wrong agentId fails
  assert.equal(
    verifyBidirectionalRegistration({
      registrationDoc: doc,
      agentId: 78,
      agentRegistry: REGISTRY,
      cardUrl: CARD_URL,
    }),
    false,
  );

  // Deactivated registration fails
  assert.equal(
    verifyBidirectionalRegistration({
      registrationDoc: { ...doc, active: false },
      agentId: 77,
      agentRegistry: REGISTRY,
      cardUrl: CARD_URL,
    }),
    false,
  );
});

test("verifyPomiIssuedPassport enforces 3-way Base Mainnet authenticity and rejects gifted tokens", () => {
  assert.equal(BASE_MAINNET_CHAIN_ID, 8453);
  assert.equal(BASE_MAINNET_ERC8004_REGISTRY, REGISTRY.toLowerCase());

  const issuerWallet = "0x1111111111111111111111111111111111111111";
  const issuerUri = "https://pomi.to/.well-known/acorn-passport.json";

  assert.deepEqual(
    verifyPomiIssuedPassport({
      issuerOwner: issuerWallet,
      expectedIssuerUri: issuerUri,
      tokenOwner: issuerWallet.toUpperCase().replace("0X", "0x"),
      tokenUri: issuerUri,
      agentWalletMetadataHex: issuerWallet.slice(2),
    }),
    { ok: true, code: "" },
  );

  // Gifted token with matching owner and matching URI, but cleared agentWallet on transferFrom -> rejected!
  assert.deepEqual(
    verifyPomiIssuedPassport({
      issuerOwner: issuerWallet,
      expectedIssuerUri: issuerUri,
      tokenOwner: issuerWallet,
      tokenUri: issuerUri,
      agentWalletMetadataHex: "0x",
    }),
    { ok: false, code: "agent_wallet_mismatch" },
  );

  assert.deepEqual(
    verifyPomiIssuedPassport({
      issuerOwner: issuerWallet,
      expectedIssuerUri: issuerUri,
      tokenOwner: issuerWallet,
      tokenUri: "https://impostor.example/.well-known/acorn-passport.json",
      agentWalletMetadataHex: issuerWallet,
    }),
    { ok: false, code: "uri_mismatch" },
  );

  assert.deepEqual(
    verifyPomiIssuedPassport({
      issuerOwner: issuerWallet,
      expectedIssuerUri: issuerUri,
      tokenOwner: "0x2222222222222222222222222222222222222222",
      tokenUri: issuerUri,
      agentWalletMetadataHex: issuerWallet,
    }),
    { ok: false, code: "owner_mismatch" },
  );
});
