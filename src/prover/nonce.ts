import { RpcProvider } from "starknet";

import { DEFAULT_MASTER_ACCOUNT_ADDRESS, DEFAULT_STARKNET_RPC_URL } from "./constants.js";

// One RpcProvider per RPC URL (read-only nonce lookups).
const providers = new Map<string, RpcProvider>();
function rpc(rpcUrl: string): RpcProvider {
  let p = providers.get(rpcUrl);
  if (!p) {
    p = new RpcProvider({ nodeUrl: rpcUrl });
    providers.set(rpcUrl, p);
  }
  return p;
}

/** Fetch the on-chain nonce for an account. Returns the hex-encoded nonce
 *  (`"0x..."`). Defaults to the hosted service's master account and RPC. */
export async function getNonce(
  address: string = DEFAULT_MASTER_ACCOUNT_ADDRESS,
  rpcUrl: string = DEFAULT_STARKNET_RPC_URL,
): Promise<string> {
  return await rpc(rpcUrl).getNonceForAddress(address, "latest");
}
