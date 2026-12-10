// Staking $WOTS on one Vault v2 vault. The stake belongs to the connected wallet and lowers the fees
// of this vault only. It can be taken back at any time, also while deposits are paused.
import { useEffect, useState } from "react";
import type { NetId, Token } from "@/config";
import { read } from "@/lib/rpc";
import { formatUnits, parseUnits } from "@/lib/units";
import { vaultOf, type Stake, type VaultState } from "@/lib/vault/chain";
import { useTokenBalance } from "@/lib/vault/funds";
import { stakeCalls, unstakeCall } from "@/lib/vault/gen";
import type { ConnectedWallet } from "@/lib/wallet";
import { dayText, share } from "./FeeLine";
import { StatusLine, field, useSend } from "./parts";

export function StakePanel({ net, vaultId, wallet, state, stake, onDone }: { net: NetId; vaultId: string; wallet: ConnectedWallet | null; state: VaultState; stake: Stake | null; onDone: () => void }) {
  const v2 = state.v2;
  const [decimals, setDecimals] = useState(18);
  const [text, setText] = useState("");
  const [tick, setTick] = useState(0);
  const { note, send, fail, busy } = useSend(net);
  const address = v2?.wots.token ?? null;
  useEffect(() => {
    if (!address) return;
    let live = true;
    read(net, address, "decimals")
      .then((r) => live && setDecimals(Number(BigInt(r[0]))))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [net, address]);
  const token: Token | null = address ? { symbol: "WOTS", address, decimals } : null;
  const held = useTokenBalance(net, wallet?.address ?? null, token, tick);
  if (!v2) return null;
  const f = (v: bigint) => formatUnits(v, decimals, 2);

  if (!token) {
    return (
      <div data-stake="closed" className="max-w-[64ch] space-y-3 text-[13.5px] text-ink-2">
        <p>Staking opens when the $WOTS address is set in the contract. That can be done once and never changed.</p>
        <p>
          A stake of {share(v2.fees.tier1Ppm)} of the $WOTS supply on a vault halves its fees, and {share(v2.fees.tier2Ppm)} removes them, once the stake has been in place for {dayText(v2.fees.minStakeAge)}.
        </p>
      </div>
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const left = stake && stake.amount > 0n ? stake.since + v2.fees.minStakeAge - now : 0;
  const value = text ? parseUnits(text, decimals) : null;
  const after = (stake?.amount ?? 0n) + (value ?? 0n);
  const run = async (kind: "stake" | "unstake") => {
    try {
      if (!wallet) throw new Error("Connect a wallet first. The stake belongs to the wallet that makes it.");
      if (!value) throw new Error("Enter an amount above zero.");
      if (kind === "stake") {
        if (state.paused) throw new Error("New stakes are paused together with new deposits. A stake can still be taken back.");
        if (held !== null && value > held) throw new Error(`Your wallet holds ${f(held)} $WOTS.`);
        await send(`Stake ${text} $WOTS`, wallet, stakeCalls(vaultOf(net, 2), token.address, vaultId, value));
      } else {
        if (value > (stake?.amount ?? 0n)) throw new Error(`Your stake on this vault is ${f(stake?.amount ?? 0n)} $WOTS.`);
        await send(`Take back ${text} $WOTS`, wallet, [unstakeCall(vaultOf(net, 2), vaultId, value)]);
      }
      setText("");
      setTick((n) => n + 1);
      onDone();
    } catch (e) {
      fail(e);
    }
  };

  return (
    <div data-stake="open">
      <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-3">
        <div>
          <dt className="label">Your stake here</dt>
          <dd data-stake-amount className="fig mt-2 text-[22px] text-ink">{stake ? f(stake.amount) : "0"}</dd>
          <dd data-stake-status className="mt-1 text-[12.5px] text-ink-3">
            {!wallet ? "Connect a wallet to see it." : !stake || stake.amount === 0n ? "Nothing staked from this wallet." : stake.discountBps >= 10000 ? "No fees on this vault." : stake.discountBps >= 5000 ? "Half fees on this vault." : left > 0 ? `Counts in ${dayText(left)}.` : "Below the first tier."}
          </dd>
        </div>
        <div>
          <dt className="label">Half fees</dt>
          <dd data-stake-tier1 className="fig mt-2 text-[22px] text-ink">{f(v2.wots.tier1)}</dd>
          <dd className="mt-1 text-[12.5px] text-ink-3">{share(v2.fees.tier1Ppm)} of supply</dd>
        </div>
        <div>
          <dt className="label">No fees</dt>
          <dd data-stake-tier2 className="fig mt-2 text-[22px] text-ink">{f(v2.wots.tier2)}</dd>
          <dd className="mt-1 text-[12.5px] text-ink-3">{share(v2.fees.tier2Ppm)} of supply</dd>
        </div>
      </dl>
      <div className="mt-5 grid gap-3 sm:grid-cols-[1fr_auto_auto]">
        <label className="relative block">
          <span className="sr-only">Amount of $WOTS</span>
          <input data-bare data-stake-input inputMode="decimal" placeholder="0.0" enterKeyHint="done" className={`${field} mono pr-20`} value={text} onChange={(e) => setText(e.target.value.replace(",", "."))} />
          <span className="mono absolute right-3 top-1/2 -translate-y-1/2 text-[12px] text-ink-3">$WOTS</span>
        </label>
        <button type="button" data-stake-go className="btn btn-primary" disabled={busy || !wallet || !value} onClick={() => run("stake")}>
          Stake
        </button>
        <button type="button" data-unstake-go className="btn btn-ghost" disabled={busy || !wallet || !value || !stake || stake.amount === 0n} onClick={() => run("unstake")}>
          Take back
        </button>
      </div>
      <p className="mono mt-3 text-[11.5px] text-ink-3">
        Your wallet: <span data-stake-wallet className="text-ink-2">{!wallet ? "not connected" : held === null ? "reading" : `${f(held)} $WOTS`}</span>
      </p>
      <p className="mt-3 max-w-[64ch] text-[12.5px] text-ink-3">
        A stake counts after {dayText(v2.fees.minStakeAge)} in place.{stake && stake.amount > 0n && value ? ` Adding to it starts that wait again for all ${f(after)} $WOTS.` : " Adding to it later starts that wait again."} Taking it back is always possible and never waits. The stake stays yours: the vault&apos;s keys cannot move it, and neither can the owner.
      </p>
      <StatusLine note={note} net={net} />
    </div>
  );
}
