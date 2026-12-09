// Everything the vault pages read from and send to the QuantumVault contract, for either network.
import { NETWORKS as NETS, type NetId, type Token } from "@/config";
import { read } from "@/lib/rpc";
import { vaultOf } from "@/lib/settings";
import { fromU256, hex, u256 } from "@/lib/units";
import { adoptTree, expiryFor, knowsTree, pickLeaf, signOnce, wots, type KeyTree } from "@/lib/wots/client";
import type { Located } from "@/lib/wots/restore";

export type Call = { contractAddress: string; entrypoint: string; calldata: string[] };
export type VaultState = {
  exists: boolean;
  pubSeed: string;
  root: string;
  h: number;
  nextLeaf: number;
  nonce: bigint;
  leavesLeft: number;
  withdrawalsLeft: number;
  low: boolean;
  /** Per token, in the order of the network's token list. */
  balances: bigint[];
  /** Most one vault may hold of each token. Zero means the token is closed to deposits, as in the contract. */
  caps: bigint[];
  /** Room left under the contract-wide cap of each token. */
  room: bigint[];
  paused: boolean;
};

const eq = (a: string, b: string) => BigInt(a) === BigInt(b);
const pair = (v: string[], i: number) => fromU256(v[i], v[i + 1]);

// How long a signed message stays valid, in seconds: 30 minutes for a withdrawal, 30 to 60 days for a
// rotation. A rotation only ever hands the vault to the next tree of the same phrase, so a long window
// costs nothing, and it keeps the reserved last key from being stranded by a slow transaction.
const WITHDRAW_LIFETIME = 30 * 60;
const ROTATE_LIFETIME = 30 * 24 * 3600;
export const NO_RECORD = "This browser has no record of what this key tree has already signed, so it cannot pick an unused one-time key safely. Rotate to a new key tree first.";

export async function loadVault(net: NetId, vaultId: string): Promise<VaultState> {
  const vault = vaultOf(net);
  const tokens = NETS[net].tokens;
  const [v, infos, paused] = await Promise.all([
    read(net, vault, "get_vault", [vaultId]),
    Promise.all(tokens.map((t) => read(net, vault, "get_token_info", [t.address]))),
    read(net, vault, "is_paused").then((r) => BigInt(r[0]) === 1n).catch(() => false),
  ]);
  const exists = BigInt(v[0]) === 1n;
  const [balances, low] = await Promise.all([
    Promise.all(tokens.map(async (t) => (exists ? pair(await read(net, vault, "balance_of", [vaultId, t.address]), 0) : 0n))),
    exists ? read(net, vault, "is_low", [vaultId]).then((r) => BigInt(r[0]) === 1n) : Promise.resolve(false),
  ]);
  return {
    exists,
    pubSeed: v[1],
    root: v[2],
    h: Number(BigInt(v[3])),
    nextLeaf: Number(BigInt(v[4])),
    nonce: BigInt(v[5]),
    leavesLeft: Number(BigInt(v[6])),
    withdrawalsLeft: Number(BigInt(v[7])),
    low,
    balances,
    caps: infos.map((i) => pair(i, 1)),
    room: infos.map((i) => {
      const total = pair(i, 3);
      const held = pair(i, 5);
      return total > held ? total - held : 0n;
    }),
    paused,
  };
}

/** What a wallet holds of each of the network's tokens. A failed read counts as unknown, not as zero. */
export async function walletBalances(net: NetId, address: string): Promise<(bigint | null)[]> {
  return Promise.all(
    NETS[net].tokens.map((t) =>
      read(net, t.address, "balance_of", [address])
        .then((r) => pair(r, 0))
        .catch(() => null),
    ),
  );
}

/** For restore: what the chain holds for the vault a first tree would have opened, or null. */
export const locateVault =
  (net: NetId) =>
  async (first: KeyTree): Promise<Located | null> => {
    const v = await read(net, vaultOf(net), "get_vault", [first.keyId]);
    return BigInt(v[0]) === 1n ? { root: v[2], h: Number(BigInt(v[3])) } : null;
  };

export const openCalls = (net: NetId, tree: { pubSeed: string; root: string; h: number }): Call[] => [{ contractAddress: vaultOf(net), entrypoint: "open_vault", calldata: [tree.pubSeed, tree.root, hex(tree.h)] }];

export const depositCalls = (net: NetId, vaultId: string, token: Token, amount: bigint): Call[] => [
  { contractAddress: token.address, entrypoint: "approve", calldata: [vaultOf(net), ...u256(amount)] },
  { contractAddress: vaultOf(net), entrypoint: "deposit", calldata: [vaultId, token.address, ...u256(amount)] },
];

/** Opening and funding in one transaction, so a new vault costs one confirmation instead of two. */
export const openAndDepositCalls = (net: NetId, vaultId: string, first: { pubSeed: string; root: string; h: number }, token: Token, amount: bigint): Call[] => [...openCalls(net, first), ...depositCalls(net, vaultId, token, amount)];

/** Why a deposit of this size would be refused, or null when it fits. */
export function depositBlock(state: VaultState | null, i: number, token: Token, amount: bigint, fmt: (v: bigint) => string): string | null {
  if (!state) return null;
  if (state.paused) return "New deposits are paused. Withdrawals still work.";
  const cap = state.caps[i] ?? 0n;
  const held = state.balances[i] ?? 0n;
  const room = state.room[i] ?? 0n;
  if (cap === 0n) return `The vault is not taking ${token.symbol} deposits for now.`;
  if (held + amount > cap) return `One vault holds at most ${fmt(cap)} ${token.symbol} for now. This one can take ${fmt(cap > held ? cap - held : 0n)} more.`;
  if (amount > room) return room === 0n ? `The vault has reached its total ${token.symbol} limit for now. Withdrawals still work.` : `The contract can take ${fmt(room)} more ${token.symbol} in total for now.`;
  return null;
}

export async function signWithdrawal(net: NetId, tree: KeyTree, vaultId: string, token: Token, recipient: string, amount: bigint): Promise<{ calls: Call[]; leaf: number; felts: number; hash: string }> {
  const vault = vaultOf(net);
  if (!knowsTree(tree.keyId)) throw new Error(NO_RECORD);
  const fresh = await loadVault(net, vaultId);
  if (!eq(fresh.root, tree.root)) throw new Error("The vault is on a different key tree than the one loaded here. Unlock it again.");
  if (fresh.withdrawalsLeft < 1) throw new Error("Only the last one-time key is left, and it is reserved for rotating to a new tree.");
  // The signature is only good until the expiry, so one that never lands cannot be used later.
  const expiry = expiryFor(tree.keyId, ["withdraw", vault, vaultId, token.address, recipient, amount, fresh.nonce].join(":"), WITHDRAW_LIFETIME);
  const msg = await wots.withdrawHash({ chainId: NETS[net].chainId, vault, vaultId, token: token.address, recipient, amount: amount.toString(), nonce: fresh.nonce.toString(), expiry });
  // The hash is computed locally. The contract's own view must agree before anything is signed.
  const onChain = (await read(net, vault, "get_withdraw_hash", [vaultId, token.address, recipient, ...u256(amount), hex(fresh.nonce), hex(expiry)]))[0];
  if (!eq(msg, onChain)) throw new Error("The contract computes a different message hash. Nothing was signed.");
  const leaf = pickLeaf(tree.keyId, fresh.nextLeaf, msg, 2 ** fresh.h - 2);
  const sig = await signOnce(tree, leaf, msg);
  return {
    calls: [{ contractAddress: vault, entrypoint: "withdraw", calldata: [vaultId, token.address, recipient, ...u256(amount), hex(expiry), hex(sig.length), ...sig] }],
    leaf,
    felts: sig.length,
    hash: msg,
  };
}

export async function signRotation(net: NetId, tree: KeyTree, vaultId: string, next: KeyTree): Promise<Call[]> {
  const vault = vaultOf(net);
  const fresh = await loadVault(net, vaultId);
  if (!eq(fresh.root, tree.root)) throw new Error("The vault is on a different key tree than the one loaded here. Unlock it again.");
  // A rotation may be signed by the last one-time key, which can never sign a second message. Its
  // window is therefore long, and a retry inside it signs the very same message again.
  const expiry = expiryFor(tree.keyId, ["rotate", vault, vaultId, next.pubSeed, next.root, next.h, fresh.nonce].join(":"), ROTATE_LIFETIME, true);
  const msg = await wots.rotateHash({ chainId: NETS[net].chainId, vault, vaultId, newPubSeed: next.pubSeed, newRoot: next.root, newH: next.h, nonce: fresh.nonce.toString(), expiry });
  const onChain = (await read(net, vault, "get_rotate_hash", [vaultId, next.pubSeed, next.root, hex(next.h), hex(fresh.nonce), hex(expiry)]))[0];
  if (!eq(msg, onChain)) throw new Error("The contract computes a different message hash. Nothing was signed.");
  // Rotation is the one call that may use the last leaf of the tree. A browser without the tree's
  // signing record uses exactly that leaf: no withdrawal can ever have been signed with it.
  const last = 2 ** fresh.h - 1;
  const leaf = knowsTree(tree.keyId) ? pickLeaf(tree.keyId, fresh.nextLeaf, msg, last) : last;
  const sig = await signOnce(tree, leaf, msg);
  return [{ contractAddress: vault, entrypoint: "rotate_root", calldata: [vaultId, next.pubSeed, next.root, hex(next.h), hex(expiry), hex(sig.length), ...sig] }];
}

export { adoptTree, knowsTree };
