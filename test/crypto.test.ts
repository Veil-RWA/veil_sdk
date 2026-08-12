// Round-trip tests: build the ciphertext exactly as Veil.cairo's encrypt_*
// helpers do, then verify the SDK's decrypt_* twins recover the plaintext.
// This pins the SDK to the contract's wire format without needing a live chain.

import { strict as assert } from "node:assert";
import { test } from "node:test";
import { ec } from "starknet";
import {
  DOMAIN,
  TWO_POW_128,
  decryptChannel,
  decryptNftId,
  decryptOutgoingRecipient,
  decryptSubchannelCollection,
  derivePublicViewingKey,
  feltAdd,
  poseidon,
} from "../src/crypto.js";

const CURVE = ec.starkCurve.CURVE;
const Fp = CURVE.Fp;
const Point = ec.starkCurve.ProjectivePoint;
const MASK_128 = TWO_POW_128 - 1n;

function liftX(x: bigint) {
  const xx = Fp.create(x);
  const rhs = Fp.add(Fp.add(Fp.mul(Fp.mul(xx, xx), xx), Fp.mul(CURVE.a, xx)), CURVE.b);
  return Point.fromAffine({ x: xx, y: Fp.sqrt(rhs) });
}

const k = 0x123456789abcdef0123456789abcdefn; // a viewing key in range
const collection = 0x049d36570d4e46f48e99674bd3fbc_8n;
const sender = 0x06f1234abc987654321fedcba0987654321abcdef1234567890abcdef012345n % CURVE.p;

test("channel ECDH round-trip (decryptChannel)", () => {
  const channelKey = poseidon([2n, sender, k, collection]);
  const r = 0x0abcdef0123456789abcdef0123456789n; // ephemeral secret
  const R = Point.BASE.multiply(r);
  const ephemeralKeyX = R.toAffine().x;

  // sender side: shared = (r · lift(K_recipient)).x
  const K = derivePublicViewingKey(k);
  const sharedSender = liftX(K).multiply(r).toAffine().x;

  const encryptedChannelKey = feltAdd(
    poseidon([DOMAIN.CHANNEL_KEY_ENCRYPTION, sharedSender]),
    channelKey,
  );
  const encryptedSender = feltAdd(poseidon([DOMAIN.CHANNEL_SENDER_ENCRYPTION, sharedSender]), sender);

  const out = decryptChannel(k, { ephemeralKeyX, encryptedChannelKey, encryptedSender });
  assert.equal(out.channelKey, channelKey, "channel key mismatch");
  assert.equal(out.sender, sender, "sender mismatch");
});

test("subchannel collection round-trip", () => {
  const channelKey = 0x777n;
  const subchannelIndex = 3;
  const salt = 0xdeadbeefn;
  const enc = feltAdd(
    poseidon([DOMAIN.SUBCHANNEL_ENCRYPTION, channelKey, BigInt(subchannelIndex), salt]),
    collection,
  );
  assert.equal(decryptSubchannelCollection(channelKey, subchannelIndex, salt, enc), collection);
});

test("outgoing recipient round-trip", () => {
  const index = 5;
  const salt = 0x1234n;
  const recipient = 0x0abc123n;
  const enc = feltAdd(
    poseidon([DOMAIN.OUTGOING_RECIPIENT_ENCRYPTION, sender, k, BigInt(index), salt]),
    recipient,
  );
  assert.equal(decryptOutgoingRecipient(sender, k, index, salt, enc), recipient);
});

test("NFT id round-trip (note encryption)", () => {
  const channelKey = 0x999n;
  const noteIndex = 7;
  const salt = 0x0fffffffffffffffffffffffffffffn & (TWO_POW_128 - 1n); // < 2^120 region
  const tokenId = 4242n; // u128
  const mask = poseidon([DOMAIN.NOTE_ENCRYPTION, channelKey, collection, BigInt(noteIndex), salt]);
  const low = (mask & MASK_128) + tokenId; // wrapping add mod 2^128 (no overflow here)
  const encryptedId = salt * TWO_POW_128 + (low & MASK_128);
  assert.equal(decryptNftId(channelKey, collection, noteIndex, encryptedId), tokenId);
});

test("public viewing key is deterministic and on-curve", () => {
  const K1 = derivePublicViewingKey(k);
  const K2 = derivePublicViewingKey(k);
  assert.equal(K1, K2);
  // lifting must succeed (valid curve x)
  assert.doesNotThrow(() => liftX(K1));
});
