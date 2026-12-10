// What the connected wallet holds, read once for every part of the page that shows it. One timer per
// wallet, however many readers.
import { useEffect, useState, useSyncExternalStore } from "react";
import type { NetId, Token } from "@/config";
import { walletBalances } from "@/lib/vault/chain";

export type Held = (bigint | null)[];
type Entry = { held: Held | null; listeners: Set<() => void>; fast: number; timer: ReturnType<typeof setTimeout> | null; loading: boolean };
const entries = new Map<string, Entry>();
const keyOf = (net: NetId, address: string) => `${net}:${BigInt(address).toString(16)}`;

async function load(key: string, net: NetId, address: string): Promise<void> {
  const e = entries.get(key);
  if (!e || e.loading) return;
  e.loading = true;
  try {
    const next = await walletBalances(net, address);
    // A failed read keeps the last known figure, so a slow node never shows a wallet as empty.
    const merged = next.map((v, i) => v ?? e.held?.[i] ?? null);
    if (!e.held || merged.some((v, i) => v !== e.held![i])) {
      e.held = merged;
      for (const l of e.listeners) l();
    }
  } finally {
    e.loading = false;
  }
}

function schedule(key: string, net: NetId, address: string): void {
  const e = entries.get(key);
  if (!e || e.timer || !e.listeners.size) return;
  e.timer = setTimeout(
    () => {
      e.timer = null;
      if (!e.listeners.size) return;
      const next = () => schedule(key, net, address);
      if (document.visibilityState === "visible") void load(key, net, address).then(next);
      else next();
    },
    e.fast > 0 ? 5000 : 12000,
  );
}

/** Reads the wallet's balances again now, for example right after a transaction. */
export function refreshFunds(net: NetId, address: string): void {
  void load(keyOf(net, address), net, address);
}

/** The wallet's balances in the order of the network's token list, or null while the first read is out. `fast` checks more often, for a page that waits for funds to arrive. */
export function useFunds(net: NetId | null, address: string | null, fast = false): Held | null {
  const key = net && address ? keyOf(net, address) : null;
  useEffect(() => {
    if (!key || !net || !address) return;
    const e = entries.get(key) ?? { held: null, listeners: new Set(), fast: 0, timer: null, loading: false };
    entries.set(key, e);
    if (fast) e.fast++;
    return () => {
      if (fast) e.fast--;
    };
  }, [key, net, address, fast]);
  return useSyncExternalStore(
    (fn) => {
      if (!key || !net || !address) return () => {};
      const e = entries.get(key) ?? { held: null, listeners: new Set(), fast: 0, timer: null, loading: false };
      entries.set(key, e);
      e.listeners.add(fn);
      void load(key, net, address).then(() => schedule(key, net, address));
      return () => {
        e.listeners.delete(fn);
        if (!e.listeners.size && e.timer) {
          clearTimeout(e.timer);
          e.timer = null;
        }
      };
    },
    () => (key ? (entries.get(key)?.held ?? null) : null),
    () => null,
  );
}

/**
 * The wallet's balance of one token outside the network's base list (xSTRK, $WOTS), or null while
 * unknown. `tick` reads it again when it changes, for example after a transaction.
 */
export function useTokenBalance(net: NetId, address: string | null, token: Token | null, tick = 0): bigint | null {
  const [v, setV] = useState<bigint | null>(null);
  const key = address && token ? `${net}:${address}:${token.address}` : null;
  useEffect(() => {
    setV(null);
    if (!address || !token) return;
    let live = true;
    const ask = () => void walletBalances(net, address, [token]).then((r) => live && r[0] !== null && setV(r[0]));
    ask();
    const timer = setInterval(() => document.visibilityState === "visible" && ask(), 12000);
    return () => {
      live = false;
      clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick]);
  return v;
}

export const isEmpty = (held: Held | null): boolean | null => (held === null ? null : held.every((v) => v === 0n) ? true : held.some((v) => v !== null && v > 0n) ? false : null);
