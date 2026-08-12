// ERC-3643 fungible balance discovery. Builds the on-chain ciphertexts exactly
// as VeilERC3643.cairo's encrypt_* helpers do, feeds them through a mock reader,
// and checks the SDK sums the right spendable balance per token (excluding
// spent notes). Pins the SDK to the contract wire format without a live chain.

import { strict as assert } from "node:assert";
import { test } from "node:test";
import { ec } from "starknet";
import {
  DOMAIN,
  TWO_POW_128,
  ChannelCiphertext,
  decryptChannel,
  derivePublicViewingKey,
  deriveNullifier,
  feltAdd,
  poseidon,
} from "../src/crypto.js";
import {
  ERC3643SubchannelRecord,
  VeilERC3643Discovery,
  VeilERC3643Reader,
} from "../src/erc3643.js";
import {
  computeNoteId,
  computeSubchannelId,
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

// ── Contract-side encryption twins (mirror VeilERC3643.cairo) ────────────────
function encNoteAmount(channelKey: bigint, token: bigint, noteIndex: number, amount: bigint, salt: bigint): bigint {
  const mask = poseidon([DOMAIN.NOTE_ENCRYPTION, channelKey, token, BigInt(noteIndex), salt]);
  const low = ((mask & MASK_128) + amount) & MASK_128;
  return salt * TWO_POW_128 + low;
}
function encSubchannelToken(channelKey: bigint, idx: number, salt: bigint, token: bigint): bigint {
  return feltAdd(poseidon([DOMAIN.SUBCHANNEL_ENCRYPTION, channelKey, BigInt(idx), salt]), token);
}
function buildIncomingChannel(k: bigint, channelKey: bigint, sender: bigint, r: bigint): ChannelCiphertext {
  const K = derivePublicViewingKey(k); // user is the recipient
  const ephemeralKeyX = Point.BASE.multiply(r).toAffine().x;
  const sharedX = liftX(K).multiply(r).toAffine().x;
  return {
    ephemeralKeyX,
    encryptedChannelKey: feltAdd(poseidon([DOMAIN.CHANNEL_KEY_ENCRYPTION, sharedX]), channelKey),
    encryptedSender: feltAdd(poseidon([DOMAIN.CHANNEL_SENDER_ENCRYPTION, sharedX]), sender),
  };
}

// ── Fixture: one incoming channel, two tokens, one spent note ────────────────
const k = 0x123456789abcdef0123456789abcdefn;
const user = 0x0a11ce00n;
const sender = 0x0b0b00n;
const tokenA = 0x049d36570d4e46f48e99674bd3fbc_8n;
const tokenB = 0x0517419d9e1d7a3c2b4e5f60718293a4b5c6d7e8f90112233445566778899aan % CURVE.p;
const channelKey = poseidon([DOMAIN.DERIVE_CHANNEL_KEY, sender, k, user]);
const SUB_SALT = 0xdeadn;
const NOTE_SALT = 0xbeefn;

// tokenA subchannel ℓ=0 with notes [100 @0, 50 @1]; tokenB subchannel ℓ=1 with [300 @0].
const subById = new Map<bigint, ERC3643SubchannelRecord>([
  [computeSubchannelId(channelKey, 0), { salt: SUB_SALT, encryptedToken: encSubchannelToken(channelKey, 0, SUB_SALT, tokenA) }],
  [computeSubchannelId(channelKey, 1), { salt: SUB_SALT, encryptedToken: encSubchannelToken(channelKey, 1, SUB_SALT, tokenB) }],
]);
const noteById = new Map<bigint, bigint>([
  [computeNoteId(channelKey, tokenA, 0), encNoteAmount(channelKey, tokenA, 0, 100n, NOTE_SALT)],
  [computeNoteId(channelKey, tokenA, 1), encNoteAmount(channelKey, tokenA, 1, 50n, NOTE_SALT)],
  [computeNoteId(channelKey, tokenB, 0), encNoteAmount(channelKey, tokenB, 0, 300n, NOTE_SALT)],
]);
// the 50-token note (tokenA index 1) is spent
const spent = new Set<bigint>([deriveNullifier(channelKey, tokenA, 1, k)]);

const reader: VeilERC3643Reader = {
  async getRecipientChannelsBatch(_recipient, start) {
    if (start === 0) return [buildIncomingChannel(k, channelKey, sender, 0x0abcdef0123456789abcdef0123456789n)];
    return [];
  },
  async getSubchannelsBatch(ids) {
    return ids.map((id) => subById.get(id) ?? { salt: 0n, encryptedToken: 0n });
  },
  async getNotesBatch(noteIds) {
    return noteIds.map((id) => noteById.get(id) ?? 0n);
  },
  async nullifiersUsedBatch(nullifiers) {
    return nullifiers.map((n) => spent.has(n));
  },
};

test("decrypts the incoming channel for the user", () => {
  const cipher = buildIncomingChannel(k, channelKey, sender, 0x0abcdef0123456789abcdef0123456789n);
  const out = decryptChannel(k, cipher);
  assert.equal(out.channelKey, channelKey, "channel key");
  assert.equal(out.sender, sender, "sender");
});

test("listOwnedNotes returns only unspent notes with decrypted amounts", async () => {
  const d = new VeilERC3643Discovery(reader);
  const notes = await d.listOwnedNotes(user, k);
  // 100 (tokenA) + 300 (tokenB); the 50 tokenA note is spent and excluded.
  assert.equal(notes.length, 2, "expected two unspent notes");
  const amounts = notes.map((n) => n.amount).sort((a, b) => (a < b ? -1 : 1));
  assert.deepEqual(amounts, [100n, 300n]);
});

test("getBalances aggregates per token, excluding spent", async () => {
  const d = new VeilERC3643Discovery(reader);
  const balances = await d.getBalances(user, k);
  const byToken = new Map(balances.map((b) => [b.token, b]));
  assert.equal(byToken.get(tokenA)?.balance, 100n, "tokenA balance");
  assert.equal(byToken.get(tokenA)?.noteCount, 1, "tokenA note count");
  assert.equal(byToken.get(tokenB)?.balance, 300n, "tokenB balance");
  assert.equal(byToken.get(tokenB)?.noteCount, 1, "tokenB note count");
});

test("getBalance returns the per-token spendable sum", async () => {
  const d = new VeilERC3643Discovery(reader);
  assert.equal(await d.getBalance(user, k, tokenA), 100n, "tokenA");
  assert.equal(await d.getBalance(user, k, tokenB), 300n, "tokenB");
  assert.equal(await d.getBalance(user, k, 0x999n), 0n, "unknown token => 0");
});

// DvP open/locked receive notes (§10.6): a filled+unlocked open note is
// spendable; an unfilled one (amount 0) and a locked (in-flight) one are not.
test("discovery counts filled+unlocked open notes, skips unfilled and locked", async () => {
  // tokenA subchannel gains three more notes at indices 2,3,4 (all OPEN/salt=1):
  //   idx2: filled 70, unlocked   → counted
  //   idx3: filled 40, LOCKED to order 0xORD → excluded (in-flight delivery)
  //   idx4: unfilled (amount 0)   → excluded
  const filledUnlocked = computeNoteId(channelKey, tokenA, 2);
  const filledLocked = computeNoteId(channelKey, tokenA, 3);
  const unfilled = computeNoteId(channelKey, tokenA, 4);
  const openNotes = new Map<bigint, bigint>([
    [filledUnlocked, TWO_POW_128 + 70n],
    [filledLocked, TWO_POW_128 + 40n],
    [unfilled, TWO_POW_128 + 0n],
  ]);
  const locks = new Map<bigint, bigint>([[filledLocked, 0x0123n]]); // order id

  const dvpReader: VeilERC3643Reader = {
    ...reader,
    async getNotesBatch(noteIds) {
      return noteIds.map((id) => openNotes.get(id) ?? noteById.get(id) ?? 0n);
    },
    async notesLockedBatch(noteIds) {
      return noteIds.map((id) => locks.get(id) ?? 0n);
    },
  };

  const d = new VeilERC3643Discovery(dvpReader);
  // tokenA: 100 (regular @0) + 70 (open @2). @1 spent, @3 locked, @4 unfilled.
  assert.equal(await d.getBalance(user, k, tokenA), 170n, "tokenA spendable");
});
