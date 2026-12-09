// What stays loaded while the app is open in this tab: the connected wallet and the key trees that
// have been unlocked. It lives in memory only, so closing or reloading the tab forgets all of it.
import { useSyncExternalStore } from "react";
import type { NetId } from "@/config";
import type { ConnectedWallet } from "@/lib/wallet";
import { wots, type KeyTree } from "@/lib/wots/client";

export type Unlocked = { tree: KeyTree; index: number };
type State = { wallet: ConnectedWallet | null; walletNet: NetId | null; trees: Record<string, Unlocked> };

let state: State = { wallet: null, walletNet: null, trees: {} };
const listeners = new Set<() => void>();
const set = (next: State) => {
  state = next;
  for (const l of listeners) l();
};
const subscribe = (fn: () => void) => {
  listeners.add(fn);
  return () => void listeners.delete(fn);
};
const SERVER: State = { wallet: null, walletNet: null, trees: {} };

export const treeKey = (net: NetId, vaultId: string) => `${net}:${BigInt(vaultId).toString(16)}`;

export function useSession(): State {
  return useSyncExternalStore(subscribe, () => state, () => SERVER);
}

export function signIn(wallet: ConnectedWallet, net: NetId): void {
  set({ ...state, wallet, walletNet: net });
}

export function signOut(): void {
  set({ ...state, wallet: null, walletNet: null });
}

export function holdTree(net: NetId, vaultId: string, u: Unlocked): void {
  const key = treeKey(net, vaultId);
  const prior = state.trees[key];
  if (prior && prior.tree.sid !== u.tree.sid) void wots.close(prior.tree.sid);
  set({ ...state, trees: { ...state.trees, [key]: u } });
}

export function lockTree(net: NetId, vaultId: string): void {
  const key = treeKey(net, vaultId);
  const prior = state.trees[key];
  if (!prior) return;
  void wots.close(prior.tree.sid);
  const trees = { ...state.trees };
  delete trees[key];
  set({ ...state, trees });
}
