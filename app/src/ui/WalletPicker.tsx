import { useEffect, useState } from "react";
import type { NetId } from "@/config";
import { NETWORKS } from "@/config";
import { INSTALL, connectWallet, findWallets, type ConnectedWallet, type WalletOption } from "@/lib/wallet";
import { ArrowUpRight } from "./Icons";
import { Spinner } from "./parts";

const LAST = "wots:wallet";
export const rememberWallet = (key: string | null) => {
  try {
    if (key) localStorage.setItem(LAST, key);
    else localStorage.removeItem(LAST);
  } catch {
    // Without storage the wallet is simply asked for again next time.
  }
};
export const lastWallet = (): string | null => {
  try {
    return localStorage.getItem(LAST);
  } catch {
    return null;
  }
};

/** The Starknet wallets this browser offers, or where to get one. */
export function WalletPicker({ net, onConnect }: { net: NetId; onConnect: (w: ConnectedWallet) => void }) {
  const [options, setOptions] = useState<WalletOption[] | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Extensions put themselves on the page a moment after it loads, so the list is read a few times.
  useEffect(() => {
    let n = 0;
    const look = () => setOptions(findWallets());
    look();
    const timer = setInterval(() => {
      look();
      if (++n >= 8) clearInterval(timer);
    }, 400);
    return () => clearInterval(timer);
  }, []);

  const connect = async (o: WalletOption) => {
    setError(null);
    setBusy(o.key);
    try {
      const w = await connectWallet(o.key, net);
      rememberWallet(o.key);
      onConnect(w);
    } catch (e) {
      const text = String((e as Error)?.message ?? "");
      setError(/reject|denied|declin|abort|cancel/i.test(text) ? "The request was declined in the wallet." : text || "The wallet did not connect.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div data-wallet-picker>
      {options && options.length > 0 ? (
        <ul className="grid gap-2.5 sm:grid-cols-2">
          {options.map((o) => (
            <li key={o.key}>
              <button type="button" data-wallet-option={o.key} disabled={busy !== null} onClick={() => connect(o)} className="row-hover flex w-full items-center justify-between gap-4 rounded-xl border border-line-2 px-4 py-3.5 text-left transition-colors duration-150 active:scale-[0.99]">
                <span className="min-w-0">
                  <span className="block font-display text-[15px] text-ink">{o.name}</span>
                  <span className="mt-0.5 block text-[12.5px] text-ink-3">{o.note}</span>
                </span>
                {busy === o.key ? <Spinner /> : <span className="mono text-[11px] uppercase tracking-[0.08em] text-accent">Connect</span>}
              </button>
            </li>
          ))}
        </ul>
      ) : options ? (
        <div data-wallet-none>
          <p className="max-w-[62ch] text-[13.5px] text-ink-2">No Starknet wallet was found in this browser. Install one, set it to {NETWORKS[net].name}, then reload this page.</p>
          <ul className="mt-4 grid gap-2.5 sm:grid-cols-2">
            {INSTALL.map((w) => (
              <li key={w.name}>
                <a href={w.url} target="_blank" rel="noreferrer" className="row-hover flex items-center justify-between gap-4 rounded-xl border border-line-2 px-4 py-3.5">
                  <span className="min-w-0">
                    <span className="block font-display text-[15px] text-ink">{w.name}</span>
                    <span className="mt-0.5 block text-[12.5px] text-ink-3">{w.note}</span>
                  </span>
                  <ArrowUpRight size={15} className="shrink-0 text-accent" />
                </a>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {error ? (
        <p role="alert" className="mt-3 text-[13px] text-coral-2">
          {error}
        </p>
      ) : null}
    </div>
  );
}
