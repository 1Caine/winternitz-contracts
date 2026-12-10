// The two generations of the Quantum Vault contract, and the one rule that keeps them apart.
//
// A one-time key that signs two different messages is broken. A v1 message is never equal to a v2
// message, so a key tree must never be used with both contracts. Each generation derives its trees
// from the same 24 words under its own account number, and every function that signs or builds a
// call for one generation refuses a tree of the other. This file is the single source of that rule
// for the hosted site and for the self-hosted app (which carries a copy of it, byte for byte).
//
// It has no imports and touches neither the browser nor the network, so it can be tested alone.

export type Gen = 1 | 2;

/** Account number of every v1 vault tree: `derive_keys(phrase, 0, tree)`. */
export const V1_ACCOUNT = 0;
/** Account number of every v2 vault tree (`VAULT_V2_ACCOUNT` in the signer, docs/SPEC-V2.md section 3). */
export const V2_ACCOUNT = 0x80000002;

export const accountOf = (gen: Gen): number => (gen === 2 ? V2_ACCOUNT : V1_ACCOUNT);
export const genOfAccount = (account: number): Gen | null => (account === V1_ACCOUNT ? 1 : account === V2_ACCOUNT ? 2 : null);
export const genName = (gen: Gen) => (gen === 2 ? "Vault v2" : "Vault v1");

export class WrongKeyPath extends Error {}

/**
 * Throws unless the tree was derived for this generation. Called before every hash, signature and
 * call that involves a key tree. A tree whose account is unknown is refused as well.
 */
export function assertTreeFor(gen: Gen, tree: { account?: number | null }): void {
  const of = typeof tree.account === "number" ? genOfAccount(tree.account) : null;
  if (of !== gen) {
    throw new WrongKeyPath(
      of === null
        ? `This key tree has no known key path, so it is not used with ${genName(gen)}. Nothing was signed.`
        : `This key tree belongs to ${genName(of)} and must never sign for ${genName(gen)}. Nothing was signed.`,
    );
  }
}

// ---------------------------------------------------------------- numbers

const MASK = (1n << 128n) - 1n;
export const hex = (v: bigint | number | string) => "0x" + BigInt(v).toString(16);
export const u256 = (v: bigint): [string, string] => [hex(v & MASK), hex(v >> 128n)];
export const fromU256 = (low: string, high: string) => BigInt(low) + (BigInt(high) << 128n);

// ---------------------------------------------------------------- fees (docs/SPEC-V2.md section 5)

export const BPS = 10_000n;
export const RATE_ONE = 10n ** 18n;
/** Hard caps in the contract. No owner call can go above them. */
export const CAPS = { withdrawFeeBps: 50, yieldFeeBps: 2_000 } as const;
/** Buybacks never get less than this share of the fees. */
export const BUYBACK_FLOOR_BPS = 3_000;
export const FEE_NOTICE_SECONDS = 7 * 24 * 3600;

export type FeeParams = { withdrawFeeBps: number; yieldFeeBps: number; minStakeAge: number; tier1Ppm: number; tier2Ppm: number };
export type Quote = { feeWithdraw: bigint; feeYield: bigint; received: bigint };
/** 0, 5,000 or 10,000: what a mature stake takes off both fees. */
export type DiscountBps = 0 | 5000 | 10000;

const cut = (bps: number, discount: number) => (BigInt(bps) * (BPS - BigInt(discount))) / BPS;
const ceilDiv = (a: bigint, b: bigint) => (a + b - 1n) / b;

/** Fee and net amount for a withdrawal of a plain token (STRK, ETH, USDC). Mirrors the contract, rounding included. */
export function quotePlain(amount: bigint, fees: Pick<FeeParams, "withdrawFeeBps">, discount: number = 0): Quote {
  const feeWithdraw = (amount * cut(fees.withdrawFeeBps, discount)) / BPS;
  return { feeWithdraw, feeYield: 0n, received: amount - feeWithdraw };
}

/**
 * Fee and net amount for a withdrawal of `amount` shares of a yield token (xSTRK).
 * `balance` and `basis` are the vault's share balance and its cost basis in the asset, `rate` is the
 * rate stored in the contract (asset per share, 18 decimals). The yield fee is taken from the gain only.
 */
export function quoteYield(amount: bigint, balance: bigint, basis: bigint, rate: bigint, fees: Pick<FeeParams, "withdrawFeeBps" | "yieldFeeBps">, discount: number = 0): Quote {
  if (amount > balance) throw new Error("The amount is above the vault balance.");
  const feeWithdraw = (amount * cut(fees.withdrawFeeBps, discount)) / BPS;
  let feeYield = 0n;
  if (rate > 0n && balance > 0n) {
    const basisOut = ceilDiv(basis * amount, balance);
    const valueOut = (amount * rate) / RATE_ONE;
    const gain = valueOut > basisOut ? valueOut - basisOut : 0n;
    feeYield = (((gain * cut(fees.yieldFeeBps, discount)) / BPS) * RATE_ONE) / rate;
  }
  return { feeWithdraw, feeYield, received: amount - feeWithdraw - feeYield };
}

/** Room left for the stored rate to move between signing and inclusion, on yield tokens only: 5 basis points of the amount. */
export const YIELD_TOLERANCE_BPS = 5n;

/**
 * The `min_received` to sign. A plain token is quoted exactly. A yield token leaves a small margin,
 * because anyone may refresh the stored rate before the withdrawal lands, which can raise the yield
 * fee by a hair. The contract rejects the withdrawal if the recipient would get less than this.
 */
export function minReceived(quote: Quote, amount: bigint, yieldToken: boolean): bigint {
  if (!yieldToken) return quote.received;
  const margin = ceilDiv(amount * YIELD_TOLERANCE_BPS, BPS);
  return quote.received > margin ? quote.received - margin : 0n;
}

/** Stake needed for each tier, from the supply the contract holds and the tier shares in parts per million. */
export function tierAmounts(supply: bigint, fees: Pick<FeeParams, "tier1Ppm" | "tier2Ppm">): { tier1: bigint; tier2: bigint } {
  return { tier1: (supply * BigInt(fees.tier1Ppm)) / 1_000_000n, tier2: (supply * BigInt(fees.tier2Ppm)) / 1_000_000n };
}

/** The discount a stake position earns now, by the contract's own rule. `since` and `now` are unix seconds. */
export function discountOf(stake: { amount: bigint; since: number }, now: number, supply: bigint, fees: FeeParams): DiscountBps {
  if (stake.amount === 0n || now < stake.since + fees.minStakeAge) return 0;
  const t = tierAmounts(supply, fees);
  if (stake.amount >= t.tier2) return 10000;
  if (stake.amount >= t.tier1) return 5000;
  return 0;
}

// ---------------------------------------------------------------- calls

export type Call = { contractAddress: string; entrypoint: string; calldata: string[] };
export const ZERO_ADDRESS = "0x0";

/** `withdraw` of v1: `[vault_id, token, recipient, amount, expiry, sig]`. */
export const withdrawCallV1 = (vault: string, a: { vaultId: string; token: string; recipient: string; amount: bigint; expiry: string | bigint; sig: string[] }): Call => ({
  contractAddress: vault,
  entrypoint: "withdraw",
  calldata: [a.vaultId, a.token, a.recipient, ...u256(a.amount), hex(a.expiry), hex(a.sig.length), ...a.sig],
});

/** `withdraw` of v2: `[vault_id, token, recipient, amount, min_received, expiry, staker, sig]`. The staker is not signed. */
export const withdrawCallV2 = (
  vault: string,
  a: { vaultId: string; token: string; recipient: string; amount: bigint; minReceived: bigint; expiry: string | bigint; staker?: string | null; sig: string[] },
): Call => ({
  contractAddress: vault,
  entrypoint: "withdraw",
  calldata: [a.vaultId, a.token, a.recipient, ...u256(a.amount), ...u256(a.minReceived), hex(a.expiry), a.staker ?? ZERO_ADDRESS, hex(a.sig.length), ...a.sig],
});

/** Arguments of `get_withdraw_hash` on v2, in the order the contract takes them. */
export const withdrawHashArgsV2 = (a: { vaultId: string; token: string; recipient: string; amount: bigint; minReceived: bigint; nonce: bigint; expiry: string | bigint }): string[] => [
  a.vaultId,
  a.token,
  a.recipient,
  ...u256(a.amount),
  ...u256(a.minReceived),
  hex(a.nonce),
  hex(a.expiry),
];

export const stakeCalls = (vault: string, wots: string, vaultId: string, amount: bigint): Call[] => [
  { contractAddress: wots, entrypoint: "approve", calldata: [vault, ...u256(amount)] },
  { contractAddress: vault, entrypoint: "stake", calldata: [vaultId, ...u256(amount)] },
];
export const unstakeCall = (vault: string, vaultId: string, amount: bigint): Call => ({ contractAddress: vault, entrypoint: "unstake", calldata: [vaultId, ...u256(amount)] });

/**
 * Moving funds from a v1 vault to a v2 vault in one wallet transaction (docs/SPEC-V2.md section 10).
 * `v1Withdraw` is the signed v1 withdrawal whose recipient is the wallet that sends the transaction.
 * `open` is the first tree of the v2 key path, or null when the v2 vault already exists.
 * The two trees are checked here once more: the v1 tree must be a v1 tree and the v2 tree a v2 tree.
 */
export function migrateCalls(a: {
  v1Withdraw: Call;
  v1Tree: { account?: number | null };
  v2Vault: string;
  v2VaultId: string;
  v2Tree: { account?: number | null; pubSeed: string; root: string; h: number };
  open: boolean;
  token: string;
  amount: bigint;
}): Call[] {
  assertTreeFor(1, a.v1Tree);
  assertTreeFor(2, a.v2Tree);
  return [
    a.v1Withdraw,
    { contractAddress: a.token, entrypoint: "approve", calldata: [a.v2Vault, ...u256(a.amount)] },
    ...(a.open ? [{ contractAddress: a.v2Vault, entrypoint: "open_vault", calldata: [a.v2Tree.pubSeed, a.v2Tree.root, hex(a.v2Tree.h)] }] : []),
    { contractAddress: a.v2Vault, entrypoint: "deposit", calldata: [a.v2VaultId, a.token, ...u256(a.amount)] },
  ];
}
