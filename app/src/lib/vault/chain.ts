// Everything the vault pages read from and send to a QuantumVault contract, for either network and
// either generation of the contract. Every function that involves a key tree takes the generation
// and refuses a tree that was derived for the other one (src/lib/vault/gen.ts).
import { NETWORKS as NETS, type Gen, type NetId, type Token } from "@/config";
import { RpcError, read } from "@/lib/rpc";
import { tokensAt, vaultAt } from "@/lib/settings";
import { fromU256, hex, u256 } from "@/lib/units";
import { adoptTree, expiryFor, knowsTree, pickLeaf, signOnce, wots, type KeyTree } from "@/lib/wots/client";
import type { Located } from "@/lib/wots/restore";
import { accountOf, assertTreeFor, minReceived, quotePlain, quoteYield, withdrawCallV1, withdrawCallV2, withdrawHashArgsV2, type FeeParams, type Quote } from "./gen";

export type Call = { contractAddress: string; entrypoint: string; calldata: string[] };
/** What only Vault v2 has: fees, the stored rate of a yield token, and the $WOTS tiers. */
export type V2State = {
  fees: FeeParams;
  /** A fee change that has been announced and not started yet, with the time it starts (unix seconds). */
  pending: { fees: FeeParams; at: number } | null;
  /** Per token: true for a share token (xSTRK). */
  yields: boolean[];
  /** Per token: true while only vaults with a mature tier 1 stake may deposit it. */
  earlyOnly: boolean[];
  /** Per token: the stored value of one whole share in its asset, 18 decimals. Zero for a plain token. */
  rates: bigint[];
  /** Per token: what the vault's shares were worth in the asset when they were deposited. */
  basis: bigint[];
  wots: { token: string | null; supply: bigint; tier1: bigint; tier2: bigint; totalStaked: bigint };
  /** Share of the fees that goes to buybacks, in basis points. */
  buybackBps: number;
};
export type VaultState = {
  gen: Gen;
  /** The tokens of this generation, in the order of every per-token list below. */
  tokens: Token[];
  /** Per token: false when the contract does not accept it at all. */
  allowed: boolean[];
  exists: boolean;
  pubSeed: string;
  root: string;
  h: number;
  nextLeaf: number;
  nonce: bigint;
  leavesLeft: number;
  withdrawalsLeft: number;
  low: boolean;
  /** Per token, in the order of `tokens`. */
  balances: bigint[];
  /** Most one vault may hold of each token. Zero means the token is closed to deposits, as in the contract. */
  caps: bigint[];
  /** Room left under the contract-wide cap of each token. */
  room: bigint[];
  paused: boolean;
  v2: V2State | null;
};
export type Stake = { amount: bigint; since: number; mature: boolean; discountBps: number };

const eq = (a: string, b: string) => BigInt(a) === BigInt(b);
const pair = (v: string[], i: number) => fromU256(v[i], v[i + 1]);
const num = (v: string) => Number(BigInt(v));
const feesFrom = (v: string[], i = 0): FeeParams => ({ withdrawFeeBps: num(v[i]), yieldFeeBps: num(v[i + 1]), minStakeAge: num(v[i + 2]), tier1Ppm: num(v[i + 3]), tier2Ppm: num(v[i + 4]) });

// How long a signed message stays valid, in seconds: 30 minutes for a withdrawal, 30 to 60 days for a
// rotation. A rotation only ever hands the vault to the next tree of the same phrase, so a long window
// costs nothing, and it keeps the reserved last key from being stranded by a slow transaction.
const WITHDRAW_LIFETIME = 30 * 60;
const ROTATE_LIFETIME = 30 * 24 * 3600;
export const NO_RECORD = "This browser has no record of what this key tree has already signed, so it cannot pick an unused one-time key safely. Rotate to a new key tree first.";

export const vaultOf = (net: NetId, gen: Gen): string => {
  const v = vaultAt(net, gen);
  if (!v) throw new Error(`${gen === 2 ? "Vault v2" : "The vault"} is not set up on ${NETS[net].name} in this app.`);
  return v;
};

// The two contracts answer most of the same views, so an address typed into the wrong field would
// look like a working vault, and a tree of one key path could open a vault on the other contract.
// Only Vault v2 has the `v1_vault` view. It is asked once per address, before anything else is read.
const kinds = new Map<string, Gen>();
export const WRONG_CONTRACT = "The contract at this address is not the generation this app was told it is. Check the two vault addresses in Settings. Nothing was signed or sent.";
export async function sureOf(net: NetId, gen: Gen): Promise<string> {
  const vault = vaultOf(net, gen);
  const key = `${net}:${BigInt(vault).toString(16)}`;
  let kind = kinds.get(key);
  if (!kind) {
    try {
      await read(net, vault, "v1_vault");
      kind = 2;
    } catch (e) {
      // A node that answered with an error says the view does not exist: a v1 contract. A node that
      // did not answer says nothing, so a v2 contract cannot be confirmed through it.
      if (!(e instanceof RpcError) || e.code === undefined) {
        if (gen === 2) throw new Error("The Starknet node did not answer. Check your connection, or choose another node in Settings.");
        return vault;
      }
      kind = 1;
    }
    kinds.set(key, kind);
  }
  if (kind !== gen) throw new Error(WRONG_CONTRACT);
  return vault;
}

export async function loadVault(net: NetId, gen: Gen, vaultId: string): Promise<VaultState> {
  const vault = await sureOf(net, gen);
  const tokens = tokensAt(net, gen);
  const [v, infos, paused, extra] = await Promise.all([
    read(net, vault, "get_vault", [vaultId]),
    Promise.all(tokens.map((t) => read(net, vault, "get_token_info", [t.address]))),
    read(net, vault, "is_paused").then((r) => BigInt(r[0]) === 1n).catch(() => false),
    gen === 2 ? Promise.all([read(net, vault, "get_fees"), read(net, vault, "get_pending_fees"), read(net, vault, "get_wots"), read(net, vault, "get_fee_wallets")]) : Promise.resolve(null),
  ]);
  const exists = BigInt(v[0]) === 1n;
  const [balances, low, basis] = await Promise.all([
    Promise.all(tokens.map(async (t) => (exists ? pair(await read(net, vault, "balance_of", [vaultId, t.address]), 0) : 0n))),
    exists ? read(net, vault, "is_low", [vaultId]).then((r) => BigInt(r[0]) === 1n) : Promise.resolve(false),
    Promise.all(tokens.map(async (t) => (gen === 2 && exists && t.kind === "yield" ? pair(await read(net, vault, "basis_of", [vaultId, t.address]), 0) : 0n))),
  ]);
  // v1: (allowed, vault_cap, global_cap, total_deposited). v2 puts the token kind after `allowed`.
  const o = gen === 2 ? 2 : 1;
  let v2: V2State | null = null;
  if (extra) {
    const [fees, pending, w, wallets] = extra;
    const at = num(pending[5]);
    v2 = {
      fees: feesFrom(fees),
      pending: at > 0 ? { fees: feesFrom(pending), at } : null,
      yields: infos.map((i) => BigInt(i[1]) === 1n),
      earlyOnly: infos.map((i) => BigInt(i[8]) === 1n),
      rates: infos.map((i) => pair(i, 9)),
      basis,
      wots: { token: BigInt(w[0]) === 0n ? null : w[0], supply: pair(w, 1), tier1: pair(w, 3), tier2: pair(w, 5), totalStaked: pair(w, 7) },
      buybackBps: num(wallets[2]),
    };
  }
  return {
    gen,
    tokens,
    allowed: infos.map((i) => BigInt(i[0]) === 1n),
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
    caps: infos.map((i) => pair(i, o)),
    room: infos.map((i) => {
      const total = pair(i, o + 2);
      const held = pair(i, o + 4);
      return total > held ? total - held : 0n;
    }),
    paused,
    v2,
  };
}

/** A stake position on a v2 vault. Nothing is staked before the $WOTS address is set. */
export async function loadStake(net: NetId, vaultId: string, staker: string): Promise<Stake> {
  const r = await read(net, vaultOf(net, 2), "get_stake", [vaultId, staker]);
  return { amount: pair(r, 0), since: num(r[2]), mature: BigInt(r[3]) === 1n, discountBps: num(r[4]) };
}

/** What a v2 withdrawal pays, computed here from the contract's own numbers. Null when the token is not in the state. */
export function quoteFor(state: VaultState, i: number, amount: bigint, discountBps: number): Quote | null {
  if (!state.v2 || i < 0 || i >= state.tokens.length) return null;
  return state.v2.yields[i] ? quoteYield(amount, state.balances[i], state.v2.basis[i], state.v2.rates[i], state.v2.fees, discountBps) : quotePlain(amount, state.v2.fees, discountBps);
}

/** What a wallet holds of each of the given tokens (the network's base list by default). A failed read counts as unknown, not as zero. */
export async function walletBalances(net: NetId, address: string, tokens: Token[] = NETS[net].tokens): Promise<(bigint | null)[]> {
  return Promise.all(
    tokens.map((t) =>
      read(net, t.address, "balance_of", [address])
        .then((r) => pair(r, 0))
        .catch(() => null),
    ),
  );
}

/** For restore: what the chain holds for the vault a first tree would have opened, or null. */
export const locateVault =
  (net: NetId, gen: Gen) =>
  async (first: KeyTree): Promise<Located | null> => {
    assertTreeFor(gen, first);
    const v = await read(net, await sureOf(net, gen), "get_vault", [first.keyId]);
    return BigInt(v[0]) === 1n ? { root: v[2], h: Number(BigInt(v[3])) } : null;
  };

export const openCalls = (net: NetId, gen: Gen, tree: { pubSeed: string; root: string; h: number }): Call[] => [{ contractAddress: vaultOf(net, gen), entrypoint: "open_vault", calldata: [tree.pubSeed, tree.root, hex(tree.h)] }];

export const depositCalls = (net: NetId, gen: Gen, vaultId: string, token: Token, amount: bigint): Call[] => [
  { contractAddress: token.address, entrypoint: "approve", calldata: [vaultOf(net, gen), ...u256(amount)] },
  { contractAddress: vaultOf(net, gen), entrypoint: "deposit", calldata: [vaultId, token.address, ...u256(amount)] },
];

/** Opening and funding in one transaction, so a new vault costs one confirmation instead of two. */
export const openAndDepositCalls = (net: NetId, gen: Gen, vaultId: string, first: { pubSeed: string; root: string; h: number }, token: Token, amount: bigint): Call[] => [...openCalls(net, gen, first), ...depositCalls(net, gen, vaultId, token, amount)];

/** Why a deposit of this size would be refused, or null when it fits. `early` says the depositing wallet holds a mature first tier stake on the vault. */
export function depositBlock(state: VaultState | null, i: number, token: Token, amount: bigint, fmt: (v: bigint) => string, early = false): string | null {
  if (!state) return null;
  if (state.paused) return "New deposits are paused. Withdrawals still work.";
  const cap = state.caps[i] ?? 0n;
  const held = state.balances[i] ?? 0n;
  const room = state.room[i] ?? 0n;
  if (state.allowed[i] === false) return `This contract does not take ${token.symbol}.`;
  if (state.v2?.earlyOnly[i] && !early) return `${token.symbol} deposits are open first to vaults with a $WOTS stake that has reached the first tier and its minimum age.`;
  if (cap === 0n) return `The vault is not taking ${token.symbol} deposits for now.`;
  if (held + amount > cap) return `One vault holds at most ${fmt(cap)} ${token.symbol} for now. This one can take ${fmt(cap > held ? cap - held : 0n)} more.`;
  if (amount > room) return room === 0n ? `The vault has reached its total ${token.symbol} limit for now. Withdrawals still work.` : `The contract can take ${fmt(room)} more ${token.symbol} in total for now.`;
  return null;
}

export type SignedWithdrawal = { calls: Call[]; leaf: number; felts: number; hash: string; quote: Quote | null; minReceived: bigint | null };

/**
 * Signs one withdrawal. `staker` (v2 only) names the wallet whose mature stake lowers the fee. It is
 * not part of the signed message: the signed `min_received` is what protects the amount.
 */
export async function signWithdrawal(net: NetId, gen: Gen, tree: KeyTree, vaultId: string, token: Token, recipient: string, amount: bigint, staker: string | null = null): Promise<SignedWithdrawal> {
  // First of all: the tree must belong to this generation. Nothing is read, hashed or signed otherwise.
  assertTreeFor(gen, tree);
  if (!knowsTree(tree.keyId)) throw new Error(NO_RECORD);
  const fresh = await loadVault(net, gen, vaultId);
  const vault = vaultOf(net, gen);
  if (!eq(fresh.root, tree.root)) throw new Error("The vault is on a different key tree than the one loaded here. Unlock it again.");
  if (fresh.withdrawalsLeft < 1) throw new Error("Only the last one-time key is left, and it is reserved for rotating to a new tree.");
  const chainId = NETS[net].chainId;
  if (gen === 2) {
    const i = fresh.tokens.findIndex((t) => eq(t.address, token.address));
    if (i < 0) throw new Error(`Vault v2 does not hold ${token.symbol}.`);
    const discount = staker ? (await loadStake(net, vaultId, staker)).discountBps : 0;
    const who = discount > 0 ? staker! : "0x0";
    const quote = quoteFor(fresh, i, amount, discount)!;
    // The fee is computed locally. The contract's own quote must agree before anything is signed.
    const q = await read(net, vault, "quote_withdraw", [vaultId, token.address, ...u256(amount), who]);
    if (pair(q, 0) !== quote.feeWithdraw || pair(q, 2) !== quote.feeYield || pair(q, 4) !== quote.received) throw new Error("The contract computes a different fee than this page. Nothing was signed. Try again in a moment.");
    const min = minReceived(quote, amount, Boolean(fresh.v2!.yields[i]));
    // The signature is only good until the expiry, so one that never lands cannot be used later.
    const expiry = expiryFor(tree.keyId, ["withdraw3", vault, vaultId, token.address, recipient, amount, min, fresh.nonce].join(":"), WITHDRAW_LIFETIME);
    const msg = await wots.withdrawHashV3({ chainId, vault, vaultId, token: token.address, recipient, amount: amount.toString(), minReceived: min.toString(), nonce: fresh.nonce.toString(), expiry });
    const onChain = (await read(net, vault, "get_withdraw_hash", withdrawHashArgsV2({ vaultId, token: token.address, recipient, amount, minReceived: min, nonce: fresh.nonce, expiry })))[0];
    if (!eq(msg, onChain)) throw new Error("The contract computes a different message hash. Nothing was signed.");
    const leaf = pickLeaf(tree.keyId, fresh.nextLeaf, msg, 2 ** fresh.h - 2);
    const sig = await signOnce(tree, leaf, msg, gen);
    return { calls: [withdrawCallV2(vault, { vaultId, token: token.address, recipient, amount, minReceived: min, expiry, staker: who, sig })], leaf, felts: sig.length, hash: msg, quote, minReceived: min };
  }
  const expiry = expiryFor(tree.keyId, ["withdraw", vault, vaultId, token.address, recipient, amount, fresh.nonce].join(":"), WITHDRAW_LIFETIME);
  const msg = await wots.withdrawHash({ chainId, vault, vaultId, token: token.address, recipient, amount: amount.toString(), nonce: fresh.nonce.toString(), expiry });
  // The hash is computed locally. The contract's own view must agree before anything is signed.
  const onChain = (await read(net, vault, "get_withdraw_hash", [vaultId, token.address, recipient, ...u256(amount), hex(fresh.nonce), hex(expiry)]))[0];
  if (!eq(msg, onChain)) throw new Error("The contract computes a different message hash. Nothing was signed.");
  const leaf = pickLeaf(tree.keyId, fresh.nextLeaf, msg, 2 ** fresh.h - 2);
  const sig = await signOnce(tree, leaf, msg, gen);
  return { calls: [withdrawCallV1(vault, { vaultId, token: token.address, recipient, amount, expiry, sig })], leaf, felts: sig.length, hash: msg, quote: null, minReceived: null };
}

export async function signRotation(net: NetId, gen: Gen, tree: KeyTree, vaultId: string, next: KeyTree): Promise<Call[]> {
  // Both trees must be on this generation's key path: the one that signs and the one that takes over.
  assertTreeFor(gen, tree);
  assertTreeFor(gen, next);
  const fresh = await loadVault(net, gen, vaultId);
  const vault = vaultOf(net, gen);
  if (!eq(fresh.root, tree.root)) throw new Error("The vault is on a different key tree than the one loaded here. Unlock it again.");
  // A rotation may be signed by the last one-time key, which can never sign a second message. Its
  // window is therefore long, and a retry inside it signs the very same message again.
  const expiry = expiryFor(tree.keyId, [gen === 2 ? "rotate3" : "rotate", vault, vaultId, next.pubSeed, next.root, next.h, fresh.nonce].join(":"), ROTATE_LIFETIME, true);
  const args = { chainId: NETS[net].chainId, vault, vaultId, newPubSeed: next.pubSeed, newRoot: next.root, newH: next.h, nonce: fresh.nonce.toString(), expiry };
  const msg = gen === 2 ? await wots.rotateHashV3(args) : await wots.rotateHash(args);
  const onChain = (await read(net, vault, "get_rotate_hash", [vaultId, next.pubSeed, next.root, hex(next.h), hex(fresh.nonce), hex(expiry)]))[0];
  if (!eq(msg, onChain)) throw new Error("The contract computes a different message hash. Nothing was signed.");
  // Rotation is the one call that may use the last leaf of the tree. A browser without the tree's
  // signing record uses exactly that leaf: no withdrawal can ever have been signed with it.
  const last = 2 ** fresh.h - 1;
  const leaf = knowsTree(tree.keyId) ? pickLeaf(tree.keyId, fresh.nextLeaf, msg, last) : last;
  const sig = await signOnce(tree, leaf, msg, gen);
  return [{ contractAddress: vault, entrypoint: "rotate_root", calldata: [vaultId, next.pubSeed, next.root, hex(next.h), hex(expiry), hex(sig.length), ...sig] }];
}

export { accountOf, adoptTree, knowsTree };
