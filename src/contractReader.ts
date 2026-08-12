// A VeilReader backed by a starknet.js Contract. Wires the key-free batch
// getters on the pool to the discovery scan. Nothing here ever sends a private
// viewing key or channel_key — only public addresses and opaque hashes.

import type { Contract } from "starknet";
import type { ChannelCiphertext } from "./crypto.js";
import type { OutgoingChannelRecord, SubchannelRecord, VeilReader } from "./discovery.js";
import type { ERC3643SubchannelRecord, VeilERC3643Reader } from "./erc3643.js";

const toBig = (v: unknown): bigint => BigInt(v as string | number | bigint);

export function makeContractReader(contract: Contract): VeilReader {
  return {
    async getRecipientChannelsBatch(recipient, start, count): Promise<ChannelCiphertext[]> {
      const res = (await contract.call("get_recipient_channels_batch", [
        recipient,
        start,
        count,
      ])) as Array<{ ephemeral_key_x: unknown; encrypted_channel_key: unknown; encrypted_sender: unknown }>;
      return res.map((c) => ({
        ephemeralKeyX: toBig(c.ephemeral_key_x),
        encryptedChannelKey: toBig(c.encrypted_channel_key),
        encryptedSender: toBig(c.encrypted_sender),
      }));
    },

    async getOutgoingChannelsBatch(ids): Promise<OutgoingChannelRecord[]> {
      const res = (await contract.call("get_outgoing_channels_batch", [ids])) as Array<{
        salt: unknown;
        encrypted_recipient: unknown;
      }>;
      return res.map((r) => ({
        salt: toBig(r.salt),
        encryptedRecipient: toBig(r.encrypted_recipient),
      }));
    },

    async getSubchannelsBatch(ids): Promise<SubchannelRecord[]> {
      const res = (await contract.call("get_subchannels_batch", [ids])) as Array<{
        salt: unknown;
        encrypted_collection: unknown;
      }>;
      return res.map((r) => ({
        salt: toBig(r.salt),
        encryptedCollection: toBig(r.encrypted_collection),
      }));
    },

    async getNotesBatch(noteIds): Promise<bigint[]> {
      const res = (await contract.call("get_notes_batch", [noteIds])) as Array<{
        encrypted_id: unknown;
      }>;
      return res.map((r) => toBig(r.encrypted_id));
    },

    async nullifiersUsedBatch(nullifiers): Promise<boolean[]> {
      const res = (await contract.call("nullifiers_used_batch", [nullifiers])) as unknown[];
      return res.map((b) => Boolean(b));
    },

    async getPublicViewingKey(user): Promise<bigint> {
      // get_viewing_key returns (public_viewing_key, EncryptedViewingKey).
      const res = (await contract.call("get_viewing_key", [user])) as [unknown, unknown];
      return toBig(res[0]);
    },
  };
}

// A VeilERC3643Reader backed by a starknet.js Contract for the multi-asset
// fungible pool. Same key-free batch getters, but notes carry `encrypted_amount`
// and subchannels carry `encrypted_token`.
export function makeVeilERC3643ContractReader(contract: Contract): VeilERC3643Reader {
  return {
    async getRecipientChannelsBatch(recipient, start, count): Promise<ChannelCiphertext[]> {
      const res = (await contract.call("get_recipient_channels_batch", [
        recipient,
        start,
        count,
      ])) as Array<{
        ephemeral_key_x: unknown;
        encrypted_channel_key: unknown;
        encrypted_sender: unknown;
      }>;
      return res.map((c) => ({
        ephemeralKeyX: toBig(c.ephemeral_key_x),
        encryptedChannelKey: toBig(c.encrypted_channel_key),
        encryptedSender: toBig(c.encrypted_sender),
      }));
    },

    async getSubchannelsBatch(ids): Promise<ERC3643SubchannelRecord[]> {
      const res = (await contract.call("get_subchannels_batch", [ids])) as Array<{
        salt: unknown;
        encrypted_token: unknown;
      }>;
      return res.map((r) => ({
        salt: toBig(r.salt),
        encryptedToken: toBig(r.encrypted_token),
      }));
    },

    async getNotesBatch(noteIds): Promise<bigint[]> {
      const res = (await contract.call("get_notes_batch", [noteIds])) as Array<{
        encrypted_amount: unknown;
      }>;
      return res.map((r) => toBig(r.encrypted_amount));
    },

    async nullifiersUsedBatch(nullifiers): Promise<boolean[]> {
      const res = (await contract.call("nullifiers_used_batch", [nullifiers])) as unknown[];
      return res.map((b) => Boolean(b));
    },

    // note_locked_order is a single getter; loop it (discovery only calls this
    // for the rare open notes, so the fan-out is small).
    async notesLockedBatch(noteIds): Promise<bigint[]> {
      const out: bigint[] = [];
      for (const id of noteIds) {
        out.push(toBig(await contract.call("note_locked_order", [id])));
      }
      return out;
    },
  };
}
