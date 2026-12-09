// The vaults this browser knows about. A record holds public facts only, plus the password-encrypted
// backup when the owner chose to keep a copy here. A phrase or a key is never written to storage.
import { useSyncExternalStore } from "react";
import type { NetId } from "@/config";
import type { Backup } from "@/lib/wots/backup";

/** The public values of the tree that opens the vault. With them a deposit can open it without the keys. */
export type FirstTree = { pubSeed: string; root: string; h: number };
export type VaultRecord = { net: NetId; contract: string; id: string; created: string; first: FirstTree | null; sealed: Backup | null };

const KEY = "wots:vaults";
const EVENT = "wots:vaults-changed";
const same = (a: string, b: string) => {
  try {
    return BigInt(a) === BigInt(b);
  } catch {
    return false;
  }
};
const is = (r: VaultRecord, net: NetId, contract: string, id: string) => r.net === net && same(r.contract, contract) && same(r.id, id);

let cacheRaw: string | null = null;
let cache: VaultRecord[] = [];

function readAll(): VaultRecord[] {
  const raw = localStorage.getItem(KEY) ?? "[]";
  if (raw === cacheRaw) return cache;
  try {
    const v = JSON.parse(raw) as VaultRecord[];
    cache = Array.isArray(v) ? v.filter((r) => r && typeof r.id === "string" && typeof r.contract === "string") : [];
  } catch {
    cache = [];
  }
  cacheRaw = raw;
  return cache;
}

function writeAll(next: VaultRecord[]) {
  localStorage.setItem(KEY, JSON.stringify(next));
  window.dispatchEvent(new Event(EVENT));
}

export const listVaults = (): VaultRecord[] => readAll();

/** Adds the vault, or updates the one already recorded. A stored backup is kept unless a new one is given. */
export function saveVault(rec: VaultRecord): void {
  const all = readAll();
  const at = all.findIndex((r) => is(r, rec.net, rec.contract, rec.id));
  if (at < 0) return writeAll([rec, ...all]);
  writeAll(all.map((r, i) => (i === at ? { ...r, first: rec.first ?? r.first, sealed: rec.sealed ?? r.sealed } : r)));
}

export function forgetVault(net: NetId, contract: string, id: string): void {
  writeAll(readAll().filter((r) => !is(r, net, contract, id)));
}

export function dropSealed(net: NetId, contract: string, id: string): void {
  writeAll(readAll().map((r) => (is(r, net, contract, id) ? { ...r, sealed: null } : r)));
}

function subscribe(fn: () => void) {
  window.addEventListener(EVENT, fn);
  window.addEventListener("storage", fn);
  return () => {
    window.removeEventListener(EVENT, fn);
    window.removeEventListener("storage", fn);
  };
}

/** Null until the browser has been read, so a page never flashes "no vaults" before it knows. */
export function useVaults(): VaultRecord[] | null {
  return useSyncExternalStore<VaultRecord[] | null>(subscribe, readAll, () => null);
}

