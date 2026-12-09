// Finding the key tree a recovery phrase is on now, without asking for a tree size.
//
// A vault id (and an account address) is fixed by the first tree: its public seed, its root and its
// height. So the first tree is built at each size the site has offered, default first, and the
// chain is asked whether that tree opened anything. The id binds the seed, the root and the height,
// so only the true owner's tree can match. After a rotation the chain holds a later tree of the same
// phrase, which is then found by its root.
import { wots, type KeyTree } from "./client";

export const DEFAULT_H = 6;
/** Sizes the site has offered, in the order they are tried. */
export const SIZES = [DEFAULT_H, 4, 8];
/** The same sizes with a known one moved to the front, for a vault this browser has a record of. */
export const sizesFrom = (h?: number | null) => (h && SIZES.includes(h) ? [h, ...SIZES.filter((x) => x !== h)] : h ? [h, ...SIZES] : SIZES);
/** Every other size that is practical to build in a browser. Tried only when asked. */
export const RARE_SIZES = [5, 7, 3, 2, 9, 10];
const MAX_TREES = 24;

export type Located = { root: string; h: number };
/** `first` holds the public values of the first tree, the one that fixes the vault id or account address. */
export type Restored = { tree: KeyTree; index: number; found: boolean; first: { keyId: string; pubSeed: string; root: string; h: number } };
export type RestoreStep = { h: number; index: number; progress: number };

const eq = (a: string, b: string) => BigInt(a) === BigInt(b);

/**
 * `locate` is given the first tree at one size and returns what the chain holds for it, or null.
 * With nothing on chain at any size the result is `found: false`, with the first tree at the default size.
 */
export async function restoreTree(
  mnemonic: string,
  account: number,
  locate: (first: KeyTree) => Promise<Located | null>,
  onStep?: (s: RestoreStep) => void,
  sizes: number[] = SIZES,
): Promise<Restored> {
  for (const h of sizes) {
    const first = await wots.open(mnemonic, account, 0, h, (progress) => onStep?.({ h, index: 0, progress }));
    const on = await locate(first);
    if (!on) {
      await wots.close(first.sid);
      continue;
    }
    const origin = { keyId: first.keyId, pubSeed: first.pubSeed, root: first.root, h: first.h };
    if (eq(on.root, first.root)) return { tree: first, index: 0, found: true, first: origin };
    await wots.close(first.sid);
    for (let index = 1; index < MAX_TREES; index++) {
      const t = await wots.open(mnemonic, account, index, on.h, (progress) => onStep?.({ h: on.h, index, progress }));
      if (eq(t.root, on.root)) return { tree: t, index, found: true, first: origin };
      await wots.close(t.sid);
    }
    throw new Error(`This phrase opened it, but its current key tree is not among the first ${MAX_TREES} trees of the phrase.`);
  }
  const h = sizes.includes(DEFAULT_H) ? DEFAULT_H : sizes[0];
  const tree = await wots.open(mnemonic, account, 0, h, (progress) => onStep?.({ h, index: 0, progress }));
  return { tree, index: 0, found: false, first: { keyId: tree.keyId, pubSeed: tree.pubSeed, root: tree.root, h: tree.h } };
}
