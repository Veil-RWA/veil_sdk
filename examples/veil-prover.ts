// Execute Veil pool functions through the SNIP-36 prover service with the
// instance-based VeilProver. Run: node --import tsx examples/veil-prover.ts
//
// `deriveCalldata` is the ABI-serialized argument list for `<op>_derive`.
// u256 args are two felts (low, high); ContractAddress/felt252/u128 are one each.

import { VeilProver } from "../src/index.js";

const veil = new VeilProver({
  veilAddress: "0x<your_deployed_veil_contract>",
  // Required: pass `endpoint` here or set VEIL_PROVER_ENDPOINT. Use https —
  // the witness (and `privateKey`, if you supply one) travels in the body.
  endpoint: "https://<your-prover-host>",
  // rpcUrl defaults to a keyless public sepolia node (VEIL_STARKNET_RPC_URL).
  // privateKey: "0x<key>", senderAddress: "0x<account>",  // to sign with your own account
});

// --- deposit -------------------------------------------------------------
async function deposit() {
  // NFT pool deposit_derive(collection, id: u256, owner, owner_private_viewing_key: u256,
  //   self_channel_ephemeral_secret_r, channel_outgoing_salt, salt: u128)
  const result = await veil.deposit(
    [
      "0x<collection>",
      "0x<id_low>", "0x0",            // id: u256
      "0x<owner>",
      "0x<viewing_key_low>", "0x0",   // owner_private_viewing_key: u256
      "0x<ephemeral_secret_r>",
      "0x<channel_outgoing_salt>",
      "0x<salt>",
    ],
    {
      onEvent: (ev) => {
        if (ev.type === "phase") console.log(`[phase] ${ev.phase}`);
        if (ev.type === "log") console.log(`[log]   ${ev.line}`);
        if (ev.type === "program_hash") console.log(`[program_hash] ${ev.programHash}`);
      },
    },
  );
  console.log("settled:", result);
}

// --- withdraw: recipient is a settle-only field --------------------------
async function withdraw() {
  for await (const ev of veil.proveAndSettleStream(
    "withdraw",
    [
      "0x<caller>",
      "0x<collection>",
      "0x<id_low>", "0x0",
      "0x<viewing_key_low>", "0x0",
      "0x<ephemeral_secret_r>",
    ],
    { settleExtra: ["0x<recipient>"] },
  )) {
    console.log(ev);
    if (ev.type === "complete") break;
    if (ev.type === "error") throw new Error(ev.message);
  }
}

deposit().catch((err) => {
  console.error("failed:", err);
  process.exit(1);
});
// withdraw().catch(...);
