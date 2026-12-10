import { useState } from "react";
import { NETWORKS, type Gen, type NetId } from "@/config";
import { tokensAt } from "@/lib/settings";
import { NO_LIMIT_TEXT, formatUnits, isNoLimit, parseUnits } from "@/lib/units";
import { depositBlock, depositCalls, loadStake, loadVault, openAndDepositCalls, openCalls, walletBalances, type VaultState } from "@/lib/vault/chain";
import { isEmpty, refreshFunds, useFunds, useTokenBalance } from "@/lib/vault/funds";
import type { FirstTree } from "@/lib/vault/registry";
import type { ConnectedWallet } from "@/lib/wallet";
import { CoinFor } from "./Coin";
import { CopyText, StatusLine, field, useSend } from "./parts";

// Kept back from Max when the fee is paid in STRK. The wallet shows the real fee in its own window.
const STRK_RESERVE = 5n * 10n ** 17n;

/**
 * Token, amount and one button. For a vault that is not on chain yet the same confirmation opens it
 * and makes the first deposit, so a new vault costs one wallet prompt. `gen` is the contract
 * generation the vault lives on: it decides the contract and the token list.
 */
export function DepositForm({ net, gen, wallet, vaultId, first, state, onDone }: { net: NetId; gen: Gen; wallet: ConnectedWallet | null; vaultId: string; first: FirstTree | null; state: VaultState | null; onDone: () => void }) {
  const tokens = tokensAt(net, gen);
  const [i, setI] = useState(0);
  const [text, setText] = useState("");
  const held = useFunds(wallet ? net : null, wallet?.address ?? null);
  const { note, setNote, send, fail, busy } = useSend(net);
  const token = tokens[i];
  const fmt = (v: bigint) => formatUnits(v, token.decimals);
  const exists = Boolean(state?.exists);
  const step = 10n ** BigInt(Math.max(token.decimals - 4, 0));

  // The base tokens are read once for the whole page. A token outside that list (xSTRK) is read here.
  const base = NETWORKS[net].tokens.findIndex((t) => t.address === token.address);
  const [tick, setTick] = useState(0);
  const extra = useTokenBalance(net, wallet?.address ?? null, base < 0 ? token : null, tick);
  const mine = base >= 0 ? (held?.[base] ?? null) : extra;
  const cap = state?.caps[i] ?? 0n;
  const empty = isEmpty(held) === true && !(extra !== null && extra > 0n);
  const earlyOnly = Boolean(state?.v2?.earlyOnly[i]);

  /** The most that can be deposited now: the balance, less room for the fee when it is paid in the same token, within the vault's limits. */
  const max = (): bigint | null => {
    if (mine === null) return null;
    let m = token.symbol === "STRK" ? mine - STRK_RESERVE : mine;
    if (state && cap > 0n) {
      const inVault = state.balances[i] ?? 0n;
      const left = cap > inVault ? cap - inVault : 0n;
      const room = state.room[i] ?? 0n;
      if (m > left) m = left;
      if (m > room) m = room;
    }
    m -= m % step;
    return m > 0n ? m : 0n;
  };
  const most = max();

  const run = async (open: boolean) => {
    try {
      if (!wallet) throw new Error("Connect a wallet first.");
      setNote({ kind: "busy", text: "Checking the vault and your balance" });
      const fresh = await loadVault(net, gen, vaultId);
      if (open) {
        if (fresh.exists) return onDone();
        if (!first) throw new Error("Unlock this vault first, so it can be opened.");
        await send("Open vault", wallet, openCalls(net, gen, first));
        refreshFunds(net, wallet.address);
        return onDone();
      }
      const amount = parseUnits(text, token.decimals);
      if (!amount) throw new Error("Enter an amount above zero.");
      // A token that is open to stakers first: the wallet that deposits must hold the stake.
      const early = fresh.v2?.earlyOnly[i] && fresh.exists ? (await loadStake(net, vaultId, wallet.address)).discountBps >= 5000 : false;
      const block = depositBlock(fresh, i, token, amount, fmt, early);
      if (block) throw new Error(block);
      const now = await walletBalances(net, wallet.address, tokens);
      // Two readings a moment apart can come from nodes that are a block apart, so the larger one counts.
      const have = now[i] !== null && mine !== null ? (now[i]! > mine ? now[i]! : mine) : (now[i] ?? mine);
      if (have !== null && amount > have) throw new Error(`Your wallet holds ${fmt(have)} ${token.symbol}.`);
      if (!fresh.exists && !first) throw new Error("Unlock this vault first, so it can be opened.");
      const calls = fresh.exists ? depositCalls(net, gen, vaultId, token, amount) : openAndDepositCalls(net, gen, vaultId, first!, token, amount);
      await send(`${fresh.exists ? "Deposit" : "Open vault and deposit"} ${text} ${token.symbol}`, wallet, calls);
      setText("");
      refreshFunds(net, wallet.address);
      setTick((n) => n + 1);
      onDone();
    } catch (e) {
      fail(e);
    }
  };

  const amountOk = /^\d*\.?\d+$/.test(text) && Number(text) > 0;

  return (
    <div data-deposit>
      <div className="flex flex-wrap gap-2">
        {tokens.map((t, k) => state?.allowed[k] === false ? null : (
          <button
            key={t.address}
            type="button"
            aria-pressed={k === i}
            data-token={t.symbol}
            onClick={() => { setI(k); setText(""); setNote(null); }}
            className={`mono inline-flex h-9 items-center gap-2 rounded-full border pl-2 pr-4 text-[12px] tracking-[0.04em] transition-colors duration-150 ${k === i ? "border-accent/60 bg-accent/10 text-ink" : "border-line-2 text-ink-2"}`}
          >
            <CoinFor of={t.symbol} size={20} />
            {t.symbol}
          </button>
        ))}
      </div>
      <div className="mt-4 grid gap-3 sm:grid-cols-[1fr_auto]">
        <label className="relative block">
          <span className="sr-only">Amount</span>
          <input data-bare data-deposit-amount inputMode="decimal" placeholder="0.0" enterKeyHint="done" className={`${field} mono pr-[108px]`} value={text} onChange={(e) => setText(e.target.value.replace(",", "."))} />
          <span className="absolute right-2 top-1/2 flex -translate-y-1/2 items-center gap-2">
            <span className="mono text-[12px] text-ink-3">{token.symbol}</span>
            <button type="button" data-deposit-max disabled={!wallet || most === null || most === 0n} onClick={() => most && setText(fmt(most).replace(/,/g, ""))} className="mono h-7 rounded-full border border-line-2 px-2.5 text-[10px] uppercase tracking-[0.08em] text-ink transition-colors duration-150 disabled:opacity-40">
              Max
            </button>
          </span>
        </label>
        <button type="button" data-deposit-go className="btn btn-primary" disabled={!wallet || busy || !amountOk || empty} onClick={() => run(false)}>
          {amountOk ? `Deposit ${text} ${token.symbol}` : "Deposit"}
        </button>
      </div>
      <dl className="mono mt-3 grid gap-x-6 gap-y-1.5 text-[11.5px] text-ink-3 sm:grid-cols-2">
        <div className="flex gap-2">
          <dt>Your wallet</dt>
          <dd data-wallet-balance className="text-ink-2">{!wallet ? "not connected" : mine === null ? (held ? "unknown" : "reading") : `${fmt(mine)} ${token.symbol}`}</dd>
        </div>
        {cap > 0n ? (
          <div className="flex gap-2">
            <dt>Limit per vault</dt>
            <dd data-limit-per-vault className="text-ink-2">{isNoLimit(cap) ? NO_LIMIT_TEXT : `${fmt(cap)} ${token.symbol}`}</dd>
          </div>
        ) : null}
        {wallet ? (
          <div className="flex gap-2 sm:col-span-2">
            <dt className="shrink-0">Network fee</dt>
            <dd data-fee-line className="text-ink-2">shown in your wallet before you confirm{token.symbol === "STRK" ? ". Max keeps 0.5 STRK back for it" : ""}</dd>
          </div>
        ) : null}
      </dl>
      {token.kind === "yield" ? (
        <p data-yield-note className="mt-3 max-w-[62ch] text-[12.5px] text-ink-3">
          {token.symbol} is a staked {token.asset} share that grows in value on its own. The vault holds the shares as they are and does nothing with them.
          {earlyOnly ? " For now it is open only to vaults with a $WOTS stake that has reached the first tier." : ""}
        </p>
      ) : null}
      {!exists && first && !empty ? <p className="mt-3 text-[12.5px] text-ink-3">The same transaction opens your vault on Starknet and makes the deposit.</p> : null}
      {wallet && empty && !busy ? (
        <div data-deposit-empty className="mt-4 rounded-[12px] border border-accent/30 bg-accent/[0.06] px-4 py-3 text-[13.5px] text-ink">
          <p>Your wallet holds no STRK, ETH or USDC on {NETWORKS[net].name}. Send some to it from an exchange or another wallet, and the balance shows here by itself.</p>
          <p className="mono mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-ink-2">
            <span className="min-w-0 break-all">{wallet.address}</span>
            <CopyText value={wallet.address} label="wallet address" />
          </p>
        </div>
      ) : null}
      {!exists && first && !empty ? (
        <button type="button" data-open-empty className="link mt-3 text-[12.5px]" disabled={!wallet || busy} onClick={() => run(true)}>
          Open it empty and deposit later
        </button>
      ) : null}
      <StatusLine note={note} net={net} />
    </div>
  );
}
