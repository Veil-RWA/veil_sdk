// Instance-based front door for executing Veil pool functions through the
// SNIP-36 prover service. Construct one `VeilProver` bound to a deployed pool
// (and, optionally, your own signer / a custom service endpoint) and call the
// operation methods — each runs `<op>_derive` in the proven virtual OS and
// submits `<op>_settle` on-chain carrying the derive's proof + proof_facts.
//
// Both Veil pools are supported; set `pool` ("erc721" default, or "erc3643").
// The pools share function names but emit different message layouts, so the
// service keys its settle assembly by (pool, operation) — that's why the
// instance carries `pool`. The shared ops below (registerViewingKey / deposit /
// privateTransfer / withdraw) apply to either; `forcedTransfer` is the ERC-3643
// agent path; the approve/* methods are NFT-only. For any other operation a pool
// defines, use `proveAndSettle(operation, ...)` directly.
//
//   const veil = new VeilProver({ veilAddress: "0x..." });
//   await veil.deposit(deriveCalldata, { onEvent: (e) => console.log(e) });
//
// `deriveCalldata` is the ABI-serialized argument list for `<op>_derive` (hex
// felts; u256 = [low, high], ContractAddress/felt252/u128 = one felt each).

import { veilProveAndSettle, veilProveAndSettleStream } from "./veil.js";
import type {
  VeilEvent,
  VeilOperation,
  VeilPool,
  VeilProveAndSettleInput,
  VeilProveAndSettleResult,
} from "./types.js";

export interface VeilProverConfig {
  /** Deployed Veil pool address (hex) every call targets. */
  veilAddress: string;
  /** Which pool this instance drives: "erc721" (default) or "erc3643". Selects
   *  the server's settle-assembly table. */
  pool?: VeilPool;
  /** SNIP-36 prover service base URL. Defaults to the hosted service. */
  endpoint?: string;
  /** Starknet RPC for read-only nonce lookups. Defaults to the hosted RPC. */
  rpcUrl?: string;
  /** Master account for the server-side fallback nonce. */
  masterAddress?: string;
  /** Default signer key (hex). Per-call `privateKey` overrides it. When set,
   *  `senderAddress` is required. */
  privateKey?: string;
  /** Default sender account (hex), used with `privateKey`. */
  senderAddress?: string;
}

/** Per-call options. `settleExtra` carries settle-only fields the derive does
 *  not produce (e.g. the NFT pool's withdraw recipient). */
export interface VeilCallOptions {
  settleExtra?: string[];
  blockNumber?: number;
  nonce?: string;
  privateKey?: string;
  senderAddress?: string;
  onEvent?: (event: VeilEvent) => void;
  signal?: AbortSignal;
}

export class VeilProver {
  constructor(private readonly config: VeilProverConfig) {
    if (!config.veilAddress) throw new Error("VeilProver: veilAddress is required");
  }

  /** Run any operation by name + raw derive calldata. */
  proveAndSettle(
    operation: VeilOperation,
    deriveCalldata: string[],
    opts: VeilCallOptions = {},
  ): Promise<VeilProveAndSettleResult> {
    return veilProveAndSettle(this.input(operation, deriveCalldata, opts));
  }

  /** Same, but yields each SSE event (phase / log / program_hash / complete). */
  proveAndSettleStream(
    operation: VeilOperation,
    deriveCalldata: string[],
    opts: VeilCallOptions = {},
  ): AsyncGenerator<VeilEvent, void, void> {
    return veilProveAndSettleStream(this.input(operation, deriveCalldata, opts));
  }

  // ── Typed per-operation shortcuts (operation name baked in) ───────────────
  registerViewingKey(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("register_viewing_key", deriveCalldata, opts);
  }
  deposit(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("deposit", deriveCalldata, opts);
  }
  privateTransfer(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("private_transfer", deriveCalldata, opts);
  }
  /** ERC-3643 pool: agent clawback / recovery (settle is agent-gated, so submit
   *  with the agent's privateKey + senderAddress). */
  forcedTransfer(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("forced_transfer", deriveCalldata, opts);
  }
  approvePrivateTransfer(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("approve_private_transfer", deriveCalldata, opts);
  }
  privateTransferAsApproved(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("private_transfer_as_approved", deriveCalldata, opts);
  }
  revokePrivateApproval(deriveCalldata: string[], opts?: VeilCallOptions) {
    return this.proveAndSettle("revoke_private_approval", deriveCalldata, opts);
  }
  /** Withdraw / unshield. Where the recipient lives differs by pool:
   *  - NFT pool: recipient is a settle-only field — pass it as `recipient` and
   *    it becomes `settleExtra: [recipient]`.
   *  - ERC-3643 pool: recipient is a `withdraw_derive` argument (bound by the
   *    proof), so put it inside `deriveCalldata`; the `recipient` arg here is
   *    ignored for this pool. */
  withdraw(deriveCalldata: string[], recipient?: string, opts: VeilCallOptions = {}) {
    const isErc3643 = this.config.pool === "erc3643";
    const settleExtra =
      opts.settleExtra ?? (!isErc3643 && recipient !== undefined ? [recipient] : undefined);
    return this.proveAndSettle("withdraw", deriveCalldata, { ...opts, settleExtra });
  }

  private input(
    operation: VeilOperation,
    deriveCalldata: string[],
    opts: VeilCallOptions,
  ): VeilProveAndSettleInput & { onEvent?: (event: VeilEvent) => void } {
    return {
      operation,
      pool: this.config.pool,
      veilAddress: this.config.veilAddress,
      deriveCalldata,
      endpoint: this.config.endpoint,
      rpcUrl: this.config.rpcUrl,
      masterAddress: this.config.masterAddress,
      settleExtra: opts.settleExtra,
      blockNumber: opts.blockNumber,
      nonce: opts.nonce,
      privateKey: opts.privateKey ?? this.config.privateKey,
      senderAddress: opts.senderAddress ?? this.config.senderAddress,
      onEvent: opts.onEvent,
      signal: opts.signal,
    };
  }
}
