// SNIP-36 prover client: execute Veil pool functions (derive → prove → settle)
// through the prover service. `VeilProver` is the instance-based front door.

export { VeilProver } from "./veilProver.js";
export type { VeilProverConfig, VeilCallOptions } from "./veilProver.js";

export {
  veilProveAndSettle,
  veilProveAndSettleStream,
  ProverHttpError,
  ProverServerError,
} from "./veil.js";
export { getNonce } from "./nonce.js";
export {
  DEFAULT_PROVER_ENDPOINT,
  DEFAULT_MASTER_ACCOUNT_ADDRESS,
  DEFAULT_STARKNET_RPC_URL,
  resolveProverEndpoint,
} from "./constants.js";
export type {
  ProverServiceConfig,
  VeilOperation,
  VeilPool,
  VeilProveAndSettleInput,
  VeilProveAndSettleResult,
  VeilEvent,
} from "./types.js";
