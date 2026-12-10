// Promise wrapper around the signing worker, plus the local record that keeps one-time keys one-time.

import { assertTreeFor, type Gen } from "../vault/gen";

/** `account` is the key path the tree was derived under. It decides which contract the tree may sign for. */
export type KeyTree = { sid: string; account: number; pubSeed: string; root: string; keyId: string; h: number };

let worker: Worker | null = null;
let seq = 0;
const waiting = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void; progress?: (p: number) => void }>();

function w(): Worker {
  if (!worker) {
    worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    // The worker is told where the WebAssembly file is, relative to the page, so the build also
    // works from a subfolder. The file is public/signer/wots_bg.wasm, copied byte for byte.
    worker.postMessage({ boot: new URL("signer/wots_bg.wasm", document.baseURI).href });
    worker.onmessage = (e: MessageEvent<{ id: number; result?: unknown; error?: string; progress?: number }>) => {
      const p = waiting.get(e.data.id);
      if (!p) return;
      if (e.data.progress !== undefined) return p.progress?.(e.data.progress);
      waiting.delete(e.data.id);
      if (e.data.error) p.reject(new Error(e.data.error));
      else p.resolve(e.data.result);
    };
  }
  return worker;
}

function call<T>(op: string, args: Record<string, unknown> = {}, progress?: (p: number) => void): Promise<T> {
  const id = ++seq;
  return new Promise<T>((resolve, reject) => {
    waiting.set(id, { resolve: resolve as (v: unknown) => void, reject, progress });
    w().postMessage({ id, op, args });
  });
}

export const wots = {
  mnemonic: () => call<string>("mnemonic"),
  validate: (mnemonic: string) => call<boolean>("validate", { mnemonic }),
  open: (mnemonic: string, account: number, tree: number, h: number, progress?: (p: number) => void) => call<KeyTree>("open", { mnemonic, account, tree, h }, progress),
  close: (sid: string) => call<boolean>("close", { sid }),
  withdrawHash: (a: { chainId: string; vault: string; vaultId: string; token: string; recipient: string; amount: string; nonce: string; expiry: string }) => call<string>("withdrawHash", a),
  rotateHash: (a: { chainId: string; vault: string; vaultId: string; newPubSeed: string; newRoot: string; newH: number; nonce: string; expiry: string }) => call<string>("rotateHash", a),
  withdrawHashV3: (a: { chainId: string; vault: string; vaultId: string; token: string; recipient: string; amount: string; minReceived: string; nonce: string; expiry: string }) => call<string>("withdrawHashV3", a),
  rotateHashV3: (a: { chainId: string; vault: string; vaultId: string; newPubSeed: string; newRoot: string; newH: number; nonce: string; expiry: string }) => call<string>("rotateHashV3", a),
};

// A one-time key must never sign two different messages. The chain counter only moves when a
// transaction lands, so the browser also remembers which message each leaf has already signed.
const usedKey = (keyId: string) => `wots:used:${keyId}`;
type Used = Record<string, string>;
const readUsed = (keyId: string): Used => {
  try {
    return JSON.parse(localStorage.getItem(usedKey(keyId)) ?? "{}") as Used;
  } catch {
    return {};
  }
};

const same = (a: string, b: string) => BigInt(a) === BigInt(b);

/** The lowest leaf at or above the chain counter that is unused, or was used for this same message. */
export function pickLeaf(keyId: string, chainNext: number, msgHash: string, lastUsable: number): number {
  const used = readUsed(keyId);
  for (let leaf = chainNext; leaf <= lastUsable; leaf++) {
    const prior = used[String(leaf)];
    if (!prior || same(prior, msgHash)) return leaf;
  }
  throw new Error("This key tree has no unused one-time keys left. Rotate to a new tree.");
}

/**
 * `gen` is the contract generation the message is for. The tree's key path is checked twice, here and
 * inside the worker that holds the keys, before the one-time key is marked as used.
 */
export async function signOnce(tree: KeyTree, leaf: number, msgHash: string, gen: Gen): Promise<string[]> {
  assertTreeFor(gen, tree);
  const used = readUsed(tree.keyId);
  const prior = used[String(leaf)];
  if (prior && !same(prior, msgHash)) throw new Error(`One-time key ${leaf} has already signed a different message.`);
  // Recorded before signing, so a crash can only waste a key, never reuse one.
  used[String(leaf)] = msgHash;
  localStorage.setItem(usedKey(tree.keyId), JSON.stringify(used));
  return call<string[]>("sign", { sid: tree.sid, leaf, msgHash, gen });
}

// A signed vault message carries an expiry time. If the same request is made again while the earlier
// one is still valid, the same expiry is used, so the message is the same and the same one-time key
// signs it. Without this, a cancelled wallet prompt would cost a fresh key on every retry.
const pendingKey = (keyId: string) => `wots:pending:${keyId}`;

/** Unix seconds until which a message for this exact request stays valid. `request` must name every signed field except the expiry. */
export function expiryFor(keyId: string, request: string, lifetimeSec: number, aligned = false): string {
  const now = Math.floor(Date.now() / 1000);
  // An aligned expiry falls on a fixed grid, one to two lifetimes ahead. Two devices that sign the same
  // request then sign the very same message, so the second signature gives nothing new away.
  const fresh = aligned ? Math.ceil(now / lifetimeSec) * lifetimeSec + lifetimeSec : now + lifetimeSec;
  let all: Record<string, number> = {};
  try {
    all = JSON.parse(localStorage.getItem(pendingKey(keyId)) ?? "{}") as Record<string, number>;
  } catch {
    all = {};
  }
  for (const k of Object.keys(all)) if (all[k] <= now) delete all[k];
  // Reuse only while a comfortable part of the window is left for the transaction to land.
  if (!all[request] || all[request] - now < Math.min(300, lifetimeSec / 2)) all[request] = fresh;
  localStorage.setItem(pendingKey(keyId), JSON.stringify(all));
  return String(all[request]);
}

// The chain only counts signatures that landed. A browser that has not followed a tree from its first
// signature cannot know whether another device has already signed with one of its keys, so it must
// not pick a key by the chain counter alone. The marker below is set only when this browser made the
// tree current itself (it opened the vault or rotated into the tree). Signing never sets it.
const knownKey = (keyId: string) => `wots:known:${keyId}`;

/** True when this browser has followed the tree since before its first signature. */
export function knowsTree(keyId: string): boolean {
  return localStorage.getItem(knownKey(keyId)) === "1";
}

/** Marks a tree that this browser has just put on chain itself, before anything signed with it. */
export function adoptTree(keyId: string): void {
  localStorage.setItem(knownKey(keyId), "1");
}
