// Verifies the SNIP-36 proof_facts builder: fixed header layout, config-hash
// determinism, message-hash formula, and the verify helper. These check the
// wire format the Veil settle tx must carry (see src/proofFacts.ts).

import { test } from "node:test";
import assert from "node:assert/strict";
import { ec, num, shortString } from "starknet";
import {
  PROOF_VERSION,
  VIRTUAL_SNOS,
  VIRTUAL_SNOS0,
  VIRTUAL_PROGRAM_HASH,
  buildMessagePayload,
  buildProofFacts,
  computeMessageHash,
  computeVirtualOsConfigHash,
  verifyProofFacts,
  type ProofFactsInput,
} from "../src/proofFacts.js";

const CHAIN = shortString.encodeShortString("SN_SEPOLIA");
const toBig = (v: string): bigint => BigInt(num.toHex(v));

const sample: ProofFactsInput = {
  poolAddress: "0x123",
  poolClassHash: "0xabc",
  serverActionsCalldata: ["0x1", "0x2", "0x3"],
  baseBlockNumber: 42n,
  baseBlockHash: "0xdeadbeef",
  chainId: CHAIN,
};

test("header constants match short strings", () => {
  assert.equal(PROOF_VERSION, BigInt(shortString.encodeShortString("PROOF0")));
  assert.equal(VIRTUAL_SNOS, BigInt(shortString.encodeShortString("VIRTUAL_SNOS")));
  assert.equal(VIRTUAL_SNOS0, BigInt(shortString.encodeShortString("VIRTUAL_SNOS0")));
});

test("proof_facts has the 9-felt SNIP-36 layout with fixed header fields", () => {
  const pf = buildProofFacts(sample);
  assert.equal(pf.length, 9);
  assert.equal(toBig(pf[0]), PROOF_VERSION);
  assert.equal(toBig(pf[1]), VIRTUAL_SNOS);
  assert.equal(toBig(pf[2]), toBig(VIRTUAL_PROGRAM_HASH));
  assert.equal(toBig(pf[3]), VIRTUAL_SNOS0);
  assert.equal(toBig(pf[4]), 42n); // base_block_number
  assert.equal(toBig(pf[5]), toBig("0xdeadbeef")); // base_block_hash
  assert.equal(toBig(pf[7]), 1n); // message_hashes length
});

test("message payload prepends the pool class hash", () => {
  const payload = buildMessagePayload("0xabc", ["0x1", "0x2"]);
  assert.deepEqual(payload.map(toBig), [toBig("0xabc"), 1n, 2n]);
});

test("message hash matches poseidon([pool, 0, len, ...payload])", () => {
  const payload = buildMessagePayload(sample.poolClassHash, sample.serverActionsCalldata);
  const expected = ec.starkCurve.poseidonHashMany([
    toBig("0x123"),
    0n,
    BigInt(payload.length),
    ...payload.map(toBig),
  ]);
  assert.equal(
    computeMessageHash(sample.poolAddress, sample.poolClassHash, sample.serverActionsCalldata),
    expected,
  );
});

test("config hash is deterministic and chain-dependent", () => {
  const a = computeVirtualOsConfigHash(CHAIN);
  const b = computeVirtualOsConfigHash(CHAIN);
  const other = computeVirtualOsConfigHash(shortString.encodeShortString("SN_MAIN"));
  assert.equal(a, b);
  assert.notEqual(toBig(a), toBig(other));
});

test("verifyProofFacts accepts the matching array and rejects tampering", () => {
  const pf = buildProofFacts(sample);
  assert.equal(verifyProofFacts(sample, pf), true);

  // Tamper with one server action → message hash changes → rejected.
  const tampered = { ...sample, serverActionsCalldata: ["0x1", "0x2", "0x4"] };
  assert.equal(verifyProofFacts(tampered, pf), false);

  // Wrong length rejected.
  assert.equal(verifyProofFacts(sample, pf.slice(0, 8)), false);
});
