// Fungible-balance discovery for the multi-asset ERC-3643 Veil pool, run
// entirely on the user's device (the viewing key `k` never leaves the process).
//
// A user's spendable balance for a token is the sum of UNSPENT note amounts the
// user OWNS. The user owns the notes in their INCOMING channels —
// recipient_channels[user] — which already includes the self-channel where
// deposits and transfer change land (it is opened as recipient_channels[user][0]
// at registration). This mirrors VeilERC3643.select_input_notes_internal
// exactly, so the SDK's balance equals the balance the contract will spend from.
//
// Notes in the user's OUTGOING channels are owned by their counterparties (the
// user cannot compute their nullifiers), so they are intentionally NOT counted.

import {
  ChannelCiphertext,
  computeNoteId,
  computeSubchannelId,
  decryptChannel,
  decryptNoteAmount,
  decryptSubchannelCollection,
  deriveNullifier,
} from "./crypto.js";
import { classifyNote } from "./dvp.js";

// Raw on-chain subchannel record (still encrypted). 0 ⇒ empty slot.
export interface ERC3643SubchannelRecord {
  salt: bigint;
  encryptedToken: bigint;
}

// Adapter wired to the pool's key-free batch getters. Every input is a public
// address or an opaque hash; no secret crosses the wire. Only the four getters
// a balance scan needs are required; `notesLockedBatch` is OPTIONAL — supply it
// to exclude DvP receive notes that are locked to an OPEN order (mirrors the
// contract's `select_input_notes_internal`, which skips `locked_note`). Without
// it, a filled-but-still-open order's receive note would be counted as spendable.
export interface VeilERC3643Reader {
  getRecipientChannelsBatch(
    recipient: bigint,
    start: number,
    count: number,
  ): Promise<ChannelCiphertext[]>;
  getSubchannelsBatch(ids: bigint[]): Promise<ERC3643SubchannelRecord[]>;
  getNotesBatch(noteIds: bigint[]): Promise<bigint[]>; // encrypted_amount values; 0 ⇒ empty
  nullifiersUsedBatch(nullifiers: bigint[]): Promise<boolean[]>;
  /** note_id -> order_id locking it (0 ⇒ unlocked). Optional. */
  notesLockedBatch?(noteIds: bigint[]): Promise<bigint[]>;
}

export interface OwnedNote {
  noteId: bigint;
  channelKey: bigint;
  token: bigint;
  amount: bigint;
  noteIndex: number;
  sender: bigint; // counterparty who funded the channel (self for deposits/change)
}

export interface TokenBalance {
  token: bigint;
  balance: bigint;
  noteCount: number;
}

const DEFAULT_PAGE = 64;

export class VeilERC3643Discovery {
  constructor(
    private readonly reader: VeilERC3643Reader,
    private readonly page: number = DEFAULT_PAGE,
  ) {}

  // Incoming channels = recipient_channels[user][0..] until an empty slot
  // (STRK20 Theorem 1: contiguous). Decrypt each to (channel_key, sender).
  private async listIncomingChannels(
    user: bigint,
    k: bigint,
  ): Promise<{ channelKey: bigint; sender: bigint }[]> {
    const out: { channelKey: bigint; sender: bigint }[] = [];
    let start = 0;
    for (;;) {
      const batch = await this.reader.getRecipientChannelsBatch(user, start, this.page);
      let stop = false;
      for (const cipher of batch) {
        if (cipher.ephemeralKeyX === 0n) {
          stop = true;
          break;
        }
        const { channelKey, sender } = decryptChannel(k, cipher);
        out.push({ channelKey, sender });
      }
      if (stop || batch.length < this.page) break;
      start += this.page;
    }
    return out;
  }

  // subchannel_id = H6(channel_key, ℓ); decrypt each to its token address.
  private async listSubchannels(
    channelKey: bigint,
  ): Promise<{ token: bigint; index: number }[]> {
    const out: { token: bigint; index: number }[] = [];
    let l = 0;
    for (;;) {
      const ids = Array.from({ length: this.page }, (_, i) => computeSubchannelId(channelKey, l + i));
      const records = await this.reader.getSubchannelsBatch(ids);
      let stop = false;
      for (let i = 0; i < records.length; i++) {
        const rec = records[i];
        if (rec.encryptedToken === 0n) {
          stop = true;
          break;
        }
        const token = decryptSubchannelCollection(channelKey, l + i, rec.salt, rec.encryptedToken);
        out.push({ token, index: l + i });
      }
      if (stop) break;
      l += this.page;
    }
    return out;
  }

  // note_id = H0(channel_key, token, i). Reads each note's spendable amount.
  // Mirrors read_note_amount_internal (§10.6):
  //   * regular note      → decrypt the hash-masked amount.
  //   * OPEN note (salt=1) → plaintext amount; an UNFILLED one (amount 0) is
  //     skipped (not spendable, its nullifier must not be burned).
  // A note LOCKED to an OPEN DvP order (its in-flight receive note) is excluded
  // when the reader exposes `notesLockedBatch`.
  private async listNotesInSubchannel(
    channelKey: bigint,
    token: bigint,
  ): Promise<{ noteId: bigint; amount: bigint; noteIndex: number }[]> {
    const out: { noteId: bigint; amount: bigint; noteIndex: number }[] = [];
    let i = 0;
    for (;;) {
      const noteIds = Array.from({ length: this.page }, (_, j) =>
        computeNoteId(channelKey, token, i + j),
      );
      const encs = await this.reader.getNotesBatch(noteIds);

      // Resolve locks for the open notes in this page (the only ones that can be
      // locked to an order), if the reader supports it.
      const openIdx = encs
        .map((enc, j) => ({ enc, j }))
        .filter(({ enc }) => classifyNote(enc).kind === "open")
        .map(({ j }) => j);
      let lockedSet = new Set<number>();
      if (openIdx.length > 0 && this.reader.notesLockedBatch) {
        const locks = await this.reader.notesLockedBatch(openIdx.map((j) => noteIds[j]));
        lockedSet = new Set(openIdx.filter((_, k) => locks[k] !== 0n));
      }

      let stop = false;
      for (let j = 0; j < encs.length; j++) {
        const note = classifyNote(encs[j]);
        if (note.kind === "empty") {
          stop = true;
          break;
        }
        if (note.kind === "open") {
          // Unfilled or in-flight (locked) → not spendable.
          if (note.amount === 0n || lockedSet.has(j)) continue;
          out.push({ noteId: noteIds[j], amount: note.amount, noteIndex: i + j });
          continue;
        }
        const amount = decryptNoteAmount(channelKey, token, i + j, encs[j]);
        out.push({ noteId: noteIds[j], amount, noteIndex: i + j });
      }
      if (stop) break;
      i += this.page;
    }
    return out;
  }

  // Every UNSPENT note the user can spend, with decrypted amount + token.
  async listOwnedNotes(user: bigint, k: bigint): Promise<OwnedNote[]> {
    const channels = await this.listIncomingChannels(user, k);

    type Candidate = OwnedNote & { nullifier: bigint };
    const candidates: Candidate[] = [];
    for (const ch of channels) {
      const subs = await this.listSubchannels(ch.channelKey);
      for (const sub of subs) {
        const notes = await this.listNotesInSubchannel(ch.channelKey, sub.token);
        for (const n of notes) {
          candidates.push({
            noteId: n.noteId,
            channelKey: ch.channelKey,
            token: sub.token,
            amount: n.amount,
            noteIndex: n.noteIndex,
            sender: ch.sender,
            nullifier: deriveNullifier(ch.channelKey, sub.token, n.noteIndex, k),
          });
        }
      }
    }

    const owned: OwnedNote[] = [];
    for (let off = 0; off < candidates.length; off += this.page) {
      const slice = candidates.slice(off, off + this.page);
      const spent = await this.reader.nullifiersUsedBatch(slice.map((c) => c.nullifier));
      slice.forEach((c, idx) => {
        if (!spent[idx]) {
          const { nullifier, ...note } = c;
          owned.push(note);
        }
      });
    }
    return owned;
  }

  // Aggregated spendable balance per token.
  async getBalances(user: bigint, k: bigint): Promise<TokenBalance[]> {
    const notes = await this.listOwnedNotes(user, k);
    const map = new Map<bigint, { balance: bigint; noteCount: number }>();
    for (const n of notes) {
      const cur = map.get(n.token) ?? { balance: 0n, noteCount: 0 };
      cur.balance += n.amount;
      cur.noteCount += 1;
      map.set(n.token, cur);
    }
    return [...map.entries()].map(([token, v]) => ({
      token,
      balance: v.balance,
      noteCount: v.noteCount,
    }));
  }

  // Spendable balance for a single token.
  async getBalance(user: bigint, k: bigint, token: bigint): Promise<bigint> {
    const notes = await this.listOwnedNotes(user, k);
    let total = 0n;
    for (const n of notes) if (n.token === token) total += n.amount;
    return total;
  }
}
