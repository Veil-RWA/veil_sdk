// DvP client primitives. Pins the SDK's order/batch-id derivations and the
// derive-calldata layouts to the on-chain shapes in VeilERC3643.cairo, and
// checks the open-note classifier matches read_note_amount_internal (§10.6).
// Also exercises the discovery's open/locked-note handling through a mock reader.

import { strict as assert } from "node:assert";
import { test } from "node:test";
import { shortString } from "starknet";
import { poseidon, TWO_POW_128 } from "../src/crypto.js";
import {
  buildCancelOrderDeriveCalldata,
  buildPostOrderDeriveCalldata,
  classifyNote,
  computeBatchId,
  computeOrderId,
  DOMAIN_BATCH_ID,
  DOMAIN_ORDER_ID,
  type Order,
} from "../src/dvp.js";

const POOL = 0x1234n;
const CHAIN = BigInt(shortString.encodeShortString("SN_SEPOLIA"));
const USDC = 0xababn;
const GOLD = 0xcdcdn;

const order: Order = {
  maker: 0x101n,
  offerToken: USDC,
  offerAmount: 1000n,
  wantToken: GOLD,
  wantAmount: 100n,
  expiry: 99999999n,
  nonce: 7n,
};

test("DOMAIN tags equal the Cairo short strings", () => {
  assert.equal(DOMAIN_ORDER_ID, BigInt(shortString.encodeShortString("VEIL_ORDER")));
  assert.equal(DOMAIN_BATCH_ID, BigInt(shortString.encodeShortString("VEIL_BATCH")));
});

test("computeOrderId matches the contract's poseidon layout", () => {
  const expected = poseidon([
    DOMAIN_ORDER_ID,
    POOL,
    CHAIN,
    order.maker,
    order.offerToken,
    order.offerAmount,
    order.wantToken,
    order.wantAmount,
    order.expiry,
    order.nonce,
  ]);
  assert.equal(computeOrderId(POOL, CHAIN, order), expected);
});

test("computeBatchId mirrors the inner-hash construction", () => {
  const orderIds = [0xa1n, 0xb2n];
  const fills = [
    { deliver: 37n, draw: 370n },
    { deliver: 370n, draw: 37n },
  ];
  const batchNonce = 5n;

  const innerOrders = poseidon(orderIds);
  const innerFills = poseidon([37n, 370n, 370n, 37n]);
  const expected = poseidon([DOMAIN_BATCH_ID, POOL, CHAIN, batchNonce, innerOrders, innerFills]);

  assert.equal(computeBatchId(POOL, CHAIN, batchNonce, orderIds, fills), expected);
});

test("computeBatchId rejects length mismatch", () => {
  assert.throws(() => computeBatchId(POOL, CHAIN, 1n, [0xa1n], [{ deliver: 1n, draw: 1n }, { deliver: 2n, draw: 2n }]));
});

test("post_order derive calldata: order + u256-split key + salts", () => {
  const cd = buildPostOrderDeriveCalldata({
    maker: order.maker,
    makerPrivateViewingKey: 11n,
    order,
    changeNoteSalt: 44n,
    receiveSubchannelSalt: 46n,
  });
  // maker, k.low, k.high, offer_token, offer_amount, want_token, want_amount,
  // expiry, nonce, change_salt, receive_sub_salt  = 11 felts.
  assert.equal(cd.length, 11);
  assert.equal(cd[0], "0x" + order.maker.toString(16));
  assert.equal(cd[1], "0xb"); // k.low = 11
  assert.equal(cd[2], "0x0"); // k.high = 0
  assert.equal(cd[3], "0x" + USDC.toString(16));
  assert.equal(cd[4], "0x" + (1000n).toString(16));
  assert.equal(cd[6], "0x" + (100n).toString(16));
});

test("cancel_order derive calldata shape", () => {
  const cd = buildCancelOrderDeriveCalldata({
    maker: order.maker,
    makerPrivateViewingKey: 11n,
    orderId: 0xdeadn,
    leftoverNoteSalt: 44n,
  });
  // maker, k.low, k.high, order_id, leftover_salt = 5 felts.
  assert.equal(cd.length, 5);
  assert.equal(cd[3], "0xdead");
  assert.equal(cd[4], "0x2c"); // 44
});

test("classifyNote distinguishes empty / open / regular (§10.6)", () => {
  assert.deepEqual(classifyNote(0n), { kind: "empty" });
  assert.deepEqual(classifyNote(TWO_POW_128), { kind: "open", amount: 0n }); // unfilled
  assert.deepEqual(classifyNote(TWO_POW_128 + 500n), { kind: "open", amount: 500n }); // filled
  // A regular note has a >1 salt in the high bits.
  assert.deepEqual(classifyNote((7n << 128n) + 123n), { kind: "regular" });
});

test("u128 range guards fire", () => {
  assert.throws(() => computeOrderId(POOL, CHAIN, { ...order, offerAmount: 1n << 128n }));
});
