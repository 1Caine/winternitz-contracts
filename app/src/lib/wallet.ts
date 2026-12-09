// The wallet that pays the network fee and funds deposits. Only browser Starknet wallets are spoken
// to, through the request interface their extension puts on the page (`window.starknet_*`). No wallet
// script is loaded into this app, and the wallet can never withdraw from a vault: only the vault's
// own one-time keys can.
import { NETWORKS, type NetId } from "@/config";

export type WalletCall = { contractAddress: string; entrypoint: string; calldata: string[] };
export type ConnectedWallet = {
  /** The key the extension is injected under, for example `starknet_braavos`. */
  key: string;
  name: string;
  address: string;
  chainId: string | null;
  execute: (calls: WalletCall[]) => Promise<string>;
};
export type WalletOption = { key: string; name: string; note: string };
export type InstallLink = { name: string; note: string; url: string };

type Injected = { id?: string; name?: string; request: (call: { type: string; params?: unknown }) => Promise<unknown> };

const KNOWN: Record<string, { name: string; note: string }> = {
  starknet_argentX: { name: "Ready", note: "The Starknet wallet formerly called Argent X." },
  starknet_braavos: { name: "Braavos", note: "Starknet wallet with hardware signer support." },
};
/** Where to get a wallet when the browser has none. These are links a person clicks, nothing is loaded from them. */
export const INSTALL: InstallLink[] = [
  { name: "Ready", note: KNOWN.starknet_argentX.note, url: "https://www.ready.co/" },
  { name: "Braavos", note: KNOWN.starknet_braavos.note, url: "https://braavos.app/download-braavos-wallet/" },
];

const injected = (key: string): Injected | null => {
  const w = (window as unknown as Record<string, Injected | undefined>)[key];
  return w && typeof w === "object" && typeof w.request === "function" ? w : null;
};

/** Every Starknet wallet the browser offers right now. Extensions inject a moment after the page loads, so ask again later. */
export function findWallets(): WalletOption[] {
  const keys = Object.getOwnPropertyNames(window).filter((k) => /^starknet(_|$)/.test(k) && injected(k));
  const seen = new Set<Injected>();
  const out: WalletOption[] = [];
  // Named wallets first, so the generic `window.starknet` alias of one of them is dropped as a duplicate.
  for (const key of keys.sort((a, b) => Number(a === "starknet") - Number(b === "starknet") || a.localeCompare(b))) {
    const w = injected(key)!;
    if (seen.has(w)) continue;
    seen.add(w);
    const known = KNOWN[key];
    out.push({ key, name: known?.name ?? w.name ?? key.replace(/^starknet_?/, "") ?? "Starknet wallet", note: known?.note ?? "A Starknet wallet in this browser." });
  }
  return out;
}

export async function connectWallet(key: string, net: NetId): Promise<ConnectedWallet> {
  const w = injected(key);
  const name = KNOWN[key]?.name ?? w?.name ?? "The wallet";
  if (!w) throw new Error(`${name} is not available in this browser.`);
  const want = NETWORKS[net];
  const accounts = (await w.request({ type: "wallet_requestAccounts" })) as string[];
  if (!accounts?.length) throw new Error("The wallet did not share an account.");
  let chainId = ((await w.request({ type: "wallet_requestChainId" }).catch(() => null)) as string | null) ?? null;
  if (chainId && BigInt(chainId) !== BigInt(want.chainId)) {
    await w.request({ type: "wallet_switchStarknetChain", params: { chainId: want.chainId } }).catch(() => null);
    chainId = ((await w.request({ type: "wallet_requestChainId" }).catch(() => null)) as string | null) ?? chainId;
    if (chainId && BigInt(chainId) !== BigInt(want.chainId)) throw new Error(`Switch your wallet to ${want.name} and try again.`);
  }
  return {
    key,
    name,
    address: accounts[0],
    chainId,
    execute: async (calls) => {
      const res = (await w.request({
        type: "wallet_addInvokeTransaction",
        params: { calls: calls.map((c) => ({ contract_address: c.contractAddress, entry_point: c.entrypoint, calldata: c.calldata })) },
      })) as { transaction_hash: string };
      if (!res?.transaction_hash) throw new Error("The wallet did not return a transaction.");
      return res.transaction_hash;
    },
  };
}
