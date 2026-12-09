// Read access to Starknet, spoken as plain JSON-RPC over fetch. These requests, to the nodes the
// person chose in Settings, are the only requests this app makes. There is no other server.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { NETWORKS, type NetId } from "@/config";
import { rpcsOf } from "./settings";
import { hex } from "./units";

const MASK_250 = (1n << 250n) - 1n;
const selectors = new Map<string, string>();
/** The Starknet selector of an entry point name: keccak-256 of the name, cut to 250 bits. */
export function selector(name: string): string {
  let s = selectors.get(name);
  if (!s) {
    const digest = keccak_256(new TextEncoder().encode(name));
    let v = 0n;
    for (const b of digest) v = (v << 8n) | BigInt(b);
    s = hex(v & MASK_250);
    selectors.set(name, s);
  }
  return s;
}

export class RpcError extends Error {
  constructor(message: string, readonly code?: number) {
    super(message);
    this.name = "RpcError";
  }
}

let seq = 0;
/** One JSON-RPC call to one node. Throws when the node does not answer, or answers with an error. */
export async function rpcCall<T>(url: string, method: string, params: unknown, timeoutMs = 12000): Promise<T> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++seq, method, params }),
      signal: ctl.signal,
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (!res.ok) throw new RpcError(`The node answered with status ${res.status}.`);
    const body = (await res.json()) as { result?: T; error?: { code?: number; message?: string; data?: unknown } };
    if (body.error) {
      const detail = typeof body.error.data === "string" ? body.error.data : body.error.data ? JSON.stringify(body.error.data) : "";
      throw new RpcError(`${body.error.message ?? "The node refused the request."} ${detail}`.trim().slice(0, 400), body.error.code);
    }
    return body.result as T;
  } finally {
    clearTimeout(timer);
  }
}

/** The same call against each node of the network in turn, until one answers. */
async function anyNode<T>(net: NetId, method: string, params: unknown): Promise<T> {
  let last: unknown;
  for (const url of rpcsOf(net)) {
    try {
      return await rpcCall<T>(url, method, params);
    } catch (e) {
      last = e;
    }
  }
  throw last instanceof Error ? last : new Error(`${NETWORKS[net].name} did not answer.`);
}

/** Calls a view function at the latest block and returns the felts it answers with. */
export function read(net: NetId, contract: string, entrypoint: string, calldata: string[] = []): Promise<string[]> {
  return anyNode<string[]>(net, "starknet_call", { request: { contract_address: contract, entry_point_selector: selector(entrypoint), calldata }, block_id: "latest" });
}

type Receipt = { execution_status?: string; finality_status?: string; revert_reason?: string };

/**
 * Waits until the transaction is in a block, and throws if it reverted. A transaction the nodes have
 * not heard of yet is asked for again. After about four minutes without a block the wait gives up
 * with a message that says the transaction may still land.
 */
export async function waitFor(net: NetId, hash: string): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < 240_000) {
    await new Promise((r) => setTimeout(r, 2500));
    let r: Receipt | null = null;
    try {
      r = await anyNode<Receipt>(net, "starknet_getTransactionReceipt", { transaction_hash: hash });
    } catch {
      // Not known to the node yet, or the node did not answer. Ask again.
      continue;
    }
    if (r.execution_status === "REVERTED") throw new Error(`The transaction reverted. ${(r.revert_reason ?? "").slice(0, 200)}`);
    // In a block: the vault's state at the latest block now includes it.
    if (r.finality_status === "ACCEPTED_ON_L2" || r.finality_status === "ACCEPTED_ON_L1") return;
  }
  throw new Error("Starknet has not confirmed the transaction yet. It may still land. Check it in the explorer before trying again.");
}

/** What one node says about itself, for the Settings page. */
export async function probe(url: string): Promise<{ chainId: string; block: number }> {
  const [chainId, block] = await Promise.all([rpcCall<string>(url, "starknet_chainId", [], 8000), rpcCall<number>(url, "starknet_blockNumber", [], 8000)]);
  return { chainId, block };
}

export const txUrl = (net: NetId, hash: string) => `${NETWORKS[net].explorer}/tx/${hash}`;
export const contractUrl = (net: NetId, address: string) => `${NETWORKS[net].explorer}/contract/${address}`;
