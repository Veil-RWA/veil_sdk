# Veil SDK

One package (`veil-sdk`) that does two things:

1. **Read** — client-side note discovery (owned NFTs / ERC-3643 balances),
   implementing the STRK20 §5.4 scan. **The private viewing key never leaves the
   device** — the SDK only sends public addresses and opaque hashes (note_id /
   subchannel_id / outgoing_channel_id / nullifier) to the RPC, and decrypts
   every ciphertext locally.
2. **Write** — `VeilProver`, a client for the SNIP-36 prover service that
   executes pool functions (deposit / transfer / withdraw / …) by proving
   `<op>_derive` in the virtual OS and submitting `<op>_settle` on-chain with the
   proof. See [Execute pool functions](#execute-pool-functions-veilprover).

This is the privacy-safe replacement for the on-chain `list_*` / `decrypt_*`
view functions that were removed from the contract (those leaked the viewing key
to the RPC provider).

## Why it's safe

| Sent to the RPC | Never sent |
|---|---|
| user address (already public — channels are indexed by it, STRK20 §5.1.2) | private viewing key `k` |
| opaque hashes the wallet computed locally | any `channel_key` |
| ciphertexts read back (useless without `k`) | any plaintext token id |

Decryption — the only step that needs `k` — happens in `crypto.ts`, in-process.

## Usage

```ts
import { Contract, RpcProvider } from "starknet";
import { VeilDiscovery, makeContractReader } from "veil-sdk";

const provider = new RpcProvider({ nodeUrl: "https://your-node" });
const veil = new Contract(VEIL_ABI, VEIL_ADDRESS, provider);

const discovery = new VeilDiscovery(makeContractReader(veil));

// k is the user's private viewing key, held locally (e.g. derived from the
// account key per STRK20 §1.2 "secretless transactions"). It is NEVER passed
// to `veil.call(...)`.
const owned = await discovery.listOwnedNfts(BigInt(userAddress), k);

for (const nft of owned) {
  console.log(`collection ${nft.collection.toString(16)} token #${nft.tokenId}`);
}
```

### ERC-3643 (fungible) pool — spendable balance

For the multi-asset ERC-3643 pool, the SDK sums the user's **unspent note
amounts per token**, mirroring the contract's `select_input_notes_internal`
(it scans the user's *incoming* channels — including the self-channel where
deposits and change land — and excludes spent notes). `k` stays on-device.

```ts
import { Contract, RpcProvider } from "starknet";
import { VeilERC3643Discovery, makeVeilERC3643ContractReader } from "veil-sdk";

const pool = new Contract(VEIL_ERC3643_ABI, POOL_ADDRESS, provider);
const discovery = new VeilERC3643Discovery(makeVeilERC3643ContractReader(pool));

// every token the user holds, with its spendable balance
for (const { token, balance, noteCount } of await discovery.getBalances(BigInt(userAddress), k)) {
  console.log(`token ${token.toString(16)}: ${balance} (${noteCount} notes)`);
}

// or a single token / the raw unspent notes
const bal = await discovery.getBalance(BigInt(userAddress), k, BigInt(tokenAddress));
const notes = await discovery.listOwnedNotes(BigInt(userAddress), k);
```

## Execute pool functions (`VeilProver`)

Discovery is read-only. To actually *move funds*, the SDK ships `VeilProver`, a
client for the SNIP-36 prover service. You construct one instance bound to a
deployed pool and call the operation methods; each one proves `<op>_derive` in
the virtual OS and submits `<op>_settle` on-chain carrying the proof + proof_facts.

```ts
import { VeilProver } from "veil-sdk";

// Set `pool` to the pool you're driving: "erc721" (default) or "erc3643".
// `endpoint` is required — pass it here or set VEIL_PROVER_ENDPOINT (see
// Configuration). Supply privateKey + senderAddress to sign with your own account.
const veil = new VeilProver({
  veilAddress: "0x<pool>",
  pool: "erc3643",
  endpoint: "https://<your-prover-host>",
});

// `deriveCalldata` is the ABI-serialized arg list for `<op>_derive`
// (hex felts; u256 = [low, high], ContractAddress/felt252/u128 = one felt each).
const result = await veil.deposit(deriveCalldata, {
  onEvent: (e) => {
    if (e.type === "phase") console.log("phase:", e.phase);
    if (e.type === "program_hash") console.log("program hash:", e.programHash);
  },
});
console.log("settled tx:", result.txHash);

// withdraw: on the NFT pool the recipient is a settle-only field, so pass it;
// on the ERC-3643 pool the recipient is part of deriveCalldata (omit it here).
await veil.withdraw(deriveCalldata, "0x<recipient>"); // NFT pool
await veil.withdraw(deriveCalldata);                  // ERC-3643 pool

// other ops: registerViewingKey, privateTransfer, forcedTransfer (ERC-3643),
// approvePrivateTransfer / privateTransferAsApproved / revokePrivateApproval (NFT)
// — or the generic veil.proveAndSettle(operation, deriveCalldata, opts) /
// .proveAndSettleStream(...).
```

Both Veil pools are supported. They share function names but emit different
message layouts, so the service keys its settle-calldata assembly by
`(pool, operation)` — that's why you set `pool`. The shared methods
(`registerViewingKey` / `deposit` / `privateTransfer` / `withdraw`) work on
either; `forcedTransfer` is the ERC-3643 agent path; `approve*` / `revoke*` are
NFT-only. For any other operation a pool defines, call
`proveAndSettle(operation, deriveCalldata, opts)` directly.

The viewing key is part of the **witness** of the proven derive — it is sent to
the prover service (which runs the virtual OS), not published on-chain. The
service you point `endpoint` at therefore sees the witness, so run your own
instance unless you trust the operator with it. Always use an `https://` endpoint:
if you pass `privateKey`, it travels in the request body.

## Configuration

The SDK ships no endpoint of ours and no API keys. Two environment variables act
as fallbacks when you don't pass values per instance:

| Variable | Required | Falls back to |
|---|---|---|
| `VEIL_PROVER_ENDPOINT` | yes, unless you pass `endpoint` | nothing — `VeilProver` throws without it |
| `VEIL_STARKNET_RPC_URL` | no | `https://starknet-sepolia.public.blastapi.io/rpc/v0_10` (keyless public node) |

The public sepolia node is rate-limited and meant for getting started — point
`VEIL_STARKNET_RPC_URL` at your own node or provider key for real use. In a
browser there is no `process.env`, so pass `endpoint` / `rpcUrl` explicitly.

## Anonymous DvP — spot settlement (`VeilDvpMaker` / `VeilDvpExchange`)

The ERC-3643 pool is a confidential **settlement layer**: a matching engine
matches orders off-chain, and Veil settles them on-chain with identities hidden
and conservation enforced. The SDK ships both sides.

**Maker** — locks a limit order through the prover (key stays in the witness):

```ts
import { VeilDvpMaker } from "veil-sdk";

const maker = new VeilDvpMaker({ veilAddress: "0x<pool>" });
const order = {
  maker, offerToken: USDC, offerAmount: 1000n,  // lock 1000 USDC
  wantToken: GOLD, wantAmount: 100n,            // want 100 GOLD (limit = 10 USDC/GOLD)
  expiry, nonce,
};
await maker.postOrder({ maker, makerPrivateViewingKey: k, order, changeNoteSalt, receiveSubchannelSalt });
const id = maker.orderId(order, chainId);       // track it on-chain via get_order

// reclaim the unfilled remainder as a PRIVATE note (works OPEN or FILLED-with-leftover):
await maker.cancelOrder({ maker, makerPrivateViewingKey: k, orderId: id, leftoverNoteSalt });
```

**Exchange** — the matching engine settles a conserved batch. KEYLESS and
PROOFLESS: it draws **arbitrary** amounts from open orders; the contract enforces
each maker's limit price, escrow cap, and per-token conservation, so the engine
can grief but never mint or steal.

```ts
import { VeilDvpExchange } from "veil-sdk";
import { Account } from "starknet";

const exch = new VeilDvpExchange({
  poolAddress, chainId,
  exchangePrivateKey,          // signs batch_id (registered via set_exchange)
  submitter: new Account(...),  // sends the tx + pays gas (or a relayer)
});

// fill order A 37 GOLD for 370 USDC, paid by order B (USDC->GOLD), one batch:
await exch.executeBatch({
  orderIds: [idA, idB],
  fills:   [{ deliver: 37n, draw: 370n }, { deliver: 370n, draw: 37n }],
  batchNonce,
});
// or exch.buildBatchCall(...) to submit through your own infra.
```

`computeOrderId` / `computeBatchId` mirror the on-chain hashes byte-for-byte, so
ids computed here match `get_order` and the exchange signature the contract
verifies. Balance discovery (`getBalances`) understands DvP receive notes — it
counts a filled, unlocked open note and skips unfilled / in-flight (locked) ones,
mirroring `select_input_notes_internal`.

## What it relies on (contract side)

Key-free batch getters on the pool (see `src/Veil.cairo`):

- `get_recipient_channels_batch(recipient, start, count)`
- `get_outgoing_channels_batch(ids)`
- `get_subchannels_batch(ids)`
- `get_notes_batch(note_ids)`
- `nullifiers_used_batch(nullifiers)`
- `get_viewing_key(user)` — for the recipient's *public* key when deriving outgoing channel keys

Every input is a public address or an opaque hash; none carry a secret.

## Algorithm (STRK20 §5.4)

1. **Incoming channels** — scan `recipient_channels[user][0..]` to the first
   empty slot; decrypt each → `(channel_key, sender)`.
2. **Outgoing channels** — `outgoing_channel_id = H4(user, k, q)` for `q=0,1,…`;
   decrypt the recipient; derive `channel_key` (needs the recipient's public
   viewing key).
3. **Subchannels** — `subchannel_id = H6(channel_key, ℓ)` → decrypt collection.
4. **Notes** — `note_id = H0(channel_key, collection, i)` → decrypt token id.
5. **Spend filter** — `nullifier = H1(channel_key, collection, i, k)`; keep only
   notes whose nullifier is unused.

Termination relies on STRK20 Theorem 1 (sequential, gap-free indices), enforced
on-chain.

## Metadata note

The RPC provider still learns *which address* is scanning (channels are indexed
by the recipient address, already public) and *which opaque hashes* are queried.
It cannot map those hashes to identities or token ids without `k`. For maximum
metadata privacy, run your own node or route reads through a privacy relay.

## Develop

```sh
npm install
npm test     # round-trip tests pinning the SDK to the contract wire format
npm run build
```
