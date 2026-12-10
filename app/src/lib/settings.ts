// The choices a person can make about where this app reads and writes: the network, the list of
// Starknet nodes, the vault contract (for people who deployed their own copy) and the Vault v2
// contract. They are kept in this browser's localStorage and nowhere else.
import { useSyncExternalStore } from "react";
import { DEFAULT_NET, NETWORKS, NET_IDS, type Gen, type NetConfig, type NetId, type Token } from "@/config";
import { isAddress } from "./units";

const NET_KEY = "wots:net";
const rpcKey = (net: NetId) => `wots:rpcs:${net}`;
const vaultKey = (net: NetId) => `wots:vault:${net}`;
const vault2Key = (net: NetId) => `wots:vault2:${net}`;
const EVENT = "wots:settings-changed";

const get = (key: string): string | null => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};
const put = (key: string, value: string | null) => {
  if (value === null) localStorage.removeItem(key);
  else localStorage.setItem(key, value);
  window.dispatchEvent(new Event(EVENT));
};

/** A node address is https, or plain http on this machine only. */
export function isRpcUrl(text: string): boolean {
  try {
    const u = new URL(text);
    return u.protocol === "https:" || (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"));
  } catch {
    return false;
  }
}

export function currentNet(): NetId {
  const saved = get(NET_KEY) as NetId | null;
  return saved && NET_IDS.includes(saved) ? saved : DEFAULT_NET;
}
export const setNet = (net: NetId) => put(NET_KEY, net);

/** The nodes in use for a network: the saved list when there is one, the defaults otherwise. */
export function rpcsOf(net: NetId): string[] {
  try {
    const saved = JSON.parse(get(rpcKey(net)) ?? "null") as unknown;
    if (Array.isArray(saved)) {
      const urls = saved.filter((u): u is string => typeof u === "string" && isRpcUrl(u));
      if (urls.length) return urls;
    }
  } catch {
    // A damaged entry falls back to the defaults.
  }
  return NETWORKS[net].rpcs;
}
export const hasCustomRpcs = (net: NetId) => get(rpcKey(net)) !== null;
/** Saves a node list, or goes back to the defaults when given null. */
export function setRpcs(net: NetId, urls: string[] | null): void {
  put(rpcKey(net), urls && urls.length ? JSON.stringify(urls) : null);
}

/** The vault contract in use: the address set in Settings, or the published one. */
export function vaultOf(net: NetId): string {
  const saved = get(vaultKey(net));
  return saved && isAddress(saved) ? saved : NETWORKS[net].vault;
}
export const hasCustomVault = (net: NetId) => {
  const saved = get(vaultKey(net));
  return Boolean(saved && isAddress(saved) && BigInt(saved) !== BigInt(NETWORKS[net].vault));
};
export function setVault(net: NetId, address: string | null): void {
  put(vaultKey(net), address && BigInt(address) !== BigInt(NETWORKS[net].vault) ? address : null);
}

/** The Vault v2 contract in use: the address set in Settings, or the published one, or null when there is none. */
export function vault2Of(net: NetId): string | null {
  const saved = get(vault2Key(net));
  if (saved && isAddress(saved)) return saved;
  return NETWORKS[net].vault2 && isAddress(NETWORKS[net].vault2) ? NETWORKS[net].vault2 : null;
}
export const hasCustomVault2 = (net: NetId) => {
  const saved = get(vault2Key(net));
  return Boolean(saved && isAddress(saved) && (!NETWORKS[net].vault2 || BigInt(saved) !== BigInt(NETWORKS[net].vault2)));
};
export function setVault2(net: NetId, address: string | null): void {
  put(vault2Key(net), address && (!NETWORKS[net].vault2 || BigInt(address) !== BigInt(NETWORKS[net].vault2)) ? address : null);
}

/** The contract of one generation, or null when that generation is not set up on the network. */
export const vaultAt = (net: NetId, gen: Gen): string | null => (gen === 2 ? vault2Of(net) : vaultOf(net));
export const tokensAt = (net: NetId, gen: Gen): Token[] => (gen === 2 ? NETWORKS[net].tokens2 : NETWORKS[net].tokens);
/** The generation new vaults are opened on: v2 once the app knows a Vault v2 contract on the network. */
export const currentGen = (net: NetId): Gen => (vault2Of(net) ? 2 : 1);
/** Which generation a recorded contract address is, or null for an address of neither. */
export function genOfContract(net: NetId, contract: string): Gen | null {
  const is = (a: string | null) => {
    try {
      return Boolean(a) && BigInt(a!) === BigInt(contract);
    } catch {
      return false;
    }
  };
  // v2 first: if the two were ever set to the same address, nothing may treat it as a v1 contract.
  return is(vault2Of(net)) ? 2 : is(vaultOf(net)) ? 1 : null;
}

function subscribe(fn: () => void) {
  window.addEventListener(EVENT, fn);
  window.addEventListener("storage", fn);
  return () => {
    window.removeEventListener(EVENT, fn);
    window.removeEventListener("storage", fn);
  };
}

// One string that changes whenever any setting does, so a component re-renders on every change.
const snapshot = () => `${currentNet()}|${NET_IDS.map((n) => `${rpcsOf(n).join(",")}|${vaultOf(n)}|${vault2Of(n) ?? ""}`).join("|")}`;

export type Settings = { net: NetId; config: NetConfig; rpcs: string[]; vault: string; customVault: boolean; customRpcs: boolean; vault2: string | null; customVault2: boolean; gen: Gen };
export function useSettings(): Settings {
  useSyncExternalStore(subscribe, snapshot, snapshot);
  const net = currentNet();
  return { net, config: NETWORKS[net], rpcs: rpcsOf(net), vault: vaultOf(net), customVault: hasCustomVault(net), customRpcs: hasCustomRpcs(net), vault2: vault2Of(net), customVault2: hasCustomVault2(net), gen: currentGen(net) };
}
/** The network the app works on, for components that need nothing else. */
export function useNet(): [NetId, (n: NetId) => void] {
  return [useSettings().net, setNet];
}
