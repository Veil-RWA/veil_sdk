// Defaults for the SNIP-36 prover service. Every one of these is overridable
// per `VeilProver` instance (or per call) — they are only fallbacks.
//
// No credential and no host of ours is baked into this file. The prover
// endpoint has no default at all: supply it via `VEIL_PROVER_ENDPOINT` or the
// `endpoint` config field.

/** Read an env var without requiring `@types/node` — returns `undefined` in a
 *  browser, where `process` does not exist. */
function readEnv(name: string): string | undefined {
  const env = (globalThis as { process?: { env?: Record<string, string | undefined> } })
    .process?.env;
  return env?.[name];
}

/** Host running the SNIP-36 Veil prove-and-settle handler, from
 *  `VEIL_PROVER_ENDPOINT`. Undefined unless you set it — see
 *  {@link resolveProverEndpoint}. */
export const DEFAULT_PROVER_ENDPOINT: string | undefined = readEnv("VEIL_PROVER_ENDPOINT");

/** Resolve the prover endpoint for a call, preferring an explicit override.
 *  Throws when neither an override nor `VEIL_PROVER_ENDPOINT` is set. */
export function resolveProverEndpoint(endpoint?: string): string {
  const resolved = endpoint ?? DEFAULT_PROVER_ENDPOINT;
  if (!resolved) {
    throw new Error(
      "no prover endpoint configured — set the VEIL_PROVER_ENDPOINT environment " +
        "variable or pass `endpoint` to the VeilProver config / call options",
    );
  }
  return resolved;
}

/** Master account the server signs with when the caller supplies no
 *  `privateKey` + `senderAddress`. A public on-chain address. */
export const DEFAULT_MASTER_ACCOUNT_ADDRESS =
  "0x07f69F195543eE9Bc33E3Fb1BF4609e96d49a7Cc9e22A136eD4A3F80570C7121";

/** Starknet JSON-RPC used for read-only nonce lookups. Override with
 *  `VEIL_STARKNET_RPC_URL`; the fallback is a keyless public sepolia node. */
export const DEFAULT_STARKNET_RPC_URL: string =
  readEnv("VEIL_STARKNET_RPC_URL") ?? "https://starknet-sepolia.public.blastapi.io/rpc/v0_10";
