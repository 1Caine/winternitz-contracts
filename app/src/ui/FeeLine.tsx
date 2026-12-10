// What a Vault v2 withdrawal pays and what arrives, shown before anything is signed. Every figure
// comes from the contract's own numbers, read a moment ago.
import type { Token } from "@/config";
import { formatUnits } from "@/lib/units";
import type { VaultState } from "@/lib/vault/chain";
import type { Quote } from "@/lib/vault/gen";

export const pct = (bps: number) => `${(bps / 100).toFixed(2).replace(/\.?0+$/, "")}%`;
/** A share of the $WOTS supply given in parts per million, as a percentage. */
export const share = (ppm: number) => `${(ppm / 10000).toFixed(4).replace(/\.?0+$/, "")}%`;
export const dayText = (seconds: number) => {
  const d = Math.ceil(seconds / 86400);
  return d <= 1 ? "less than a day" : `${d} days`;
};

export function FeeLine({ token, state, index, amount, quote, min, discountBps }: { token: Token; state: VaultState; index: number; amount: bigint | null; quote: Quote | null; min: bigint | null; discountBps: number }) {
  const v2 = state.v2;
  if (!v2) return null;
  const isYield = Boolean(v2.yields[index]);
  const f = (v: bigint) => formatUnits(v, token.decimals, 6);
  const off = discountBps >= 10000 ? "Your $WOTS stake removes the fees on this vault." : discountBps >= 5000 ? "Your $WOTS stake halves the fees on this vault." : null;
  return (
    <dl data-fee-quote className="mono mt-4 grid gap-x-6 gap-y-1.5 text-[11.5px] text-ink-3 sm:grid-cols-2">
      <div className="flex gap-2">
        <dt>Withdrawal fee</dt>
        <dd data-fee-withdraw className="text-ink-2">
          {quote ? `${f(quote.feeWithdraw)} ${token.symbol}` : pct(Math.floor((v2.fees.withdrawFeeBps * (10000 - discountBps)) / 10000))}
        </dd>
      </div>
      {isYield ? (
        <div className="flex gap-2">
          <dt>Yield fee</dt>
          <dd data-fee-yield className="text-ink-2">
            {quote ? `${f(quote.feeYield)} ${token.symbol}` : `${pct(Math.floor((v2.fees.yieldFeeBps * (10000 - discountBps)) / 10000))} of the gain`}
          </dd>
        </div>
      ) : null}
      {quote && amount ? (
        <div className="flex gap-2 sm:col-span-2">
          <dt className="shrink-0">You receive</dt>
          <dd data-fee-received className="text-ink">
            {f(quote.received)} {token.symbol}
            {min !== null && min !== quote.received ? <span className="text-ink-3">, and never less than {f(min)}</span> : null}
          </dd>
        </div>
      ) : null}
      {off ? <div data-fee-discount className="text-accent-2 sm:col-span-2">{off}</div> : null}
      {isYield ? <div className="sm:col-span-2">The yield fee is taken only from what the shares gained while they were in the vault, never from what you put in.</div> : null}
    </dl>
  );
}

/** The fees in force on Vault v2 in one sentence, with any announced change. */
export function FeeTerms({ state }: { state: VaultState | null }) {
  const v2 = state?.v2;
  if (!v2) return <span data-terms-line>Reading the fees from the contract.</span>;
  const hasYield = v2.yields.some(Boolean);
  const p = v2.pending;
  return (
    <span data-terms-line>
      {pct(v2.fees.withdrawFeeBps)} on withdrawals{hasYield ? ` and ${pct(v2.fees.yieldFeeBps)} of the yield a share token earned in the vault` : ""}. Deposits are free. A $WOTS stake of {share(v2.fees.tier1Ppm)} of supply on a vault halves its fees and {share(v2.fees.tier2Ppm)} removes them, after {dayText(v2.fees.minStakeAge)} in place.
      {p ? (
        <span data-terms-pending className="mt-2 block text-coral-2">
          Announced for {new Date(p.at * 1000).toISOString().slice(0, 10)}: withdrawal fee {pct(p.fees.withdrawFeeBps)}, yield fee {pct(p.fees.yieldFeeBps)}, tiers {share(p.fees.tier1Ppm)} and {share(p.fees.tier2Ppm)} of supply.
        </span>
      ) : null}
    </span>
  );
}
