// Small pieces shared by the open-a-vault flow and the My Vaults page.
import { useState, type ReactNode } from "react";
import { NETWORKS, NET_IDS, type NetId } from "@/config";
import { txUrl, waitFor } from "@/lib/rpc";
import type { ConnectedWallet, WalletCall } from "@/lib/wallet";
import { ArrowUpRight, Check } from "./Icons";

export type Note = { kind: "ok" | "error" | "busy"; text: string; tx?: string };

export const field = "h-11 w-full rounded-xl border border-line bg-bg/60 px-3.5 text-[16px] text-ink outline-none placeholder:text-ink-3 focus:border-accent/60";

export function Spinner({ dark = false }: { dark?: boolean }) {
  return <span aria-hidden className={`h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-[1.5px] border-t-transparent ${dark ? "border-[#2a1f1c]" : "border-accent"}`} />;
}

export function StatusLine({ note, net }: { note: Note | null; net: NetId }) {
  if (!note) return null;
  return (
    <p data-status={note.kind} role={note.kind === "error" ? "alert" : "status"} className={`mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] ${note.kind === "error" ? "text-coral-2" : "text-ink-2"}`}>
      {note.kind === "busy" ? <Spinner /> : null}
      <span className="min-w-0 break-words">{note.text}</span>
      {note.tx ? (
        <a data-status-tx={note.tx} href={txUrl(net, note.tx)} target="_blank" rel="noreferrer" className="link inline-flex items-center gap-1">
          View transaction <ArrowUpRight size={12} />
        </a>
      ) : null}
    </p>
  );
}

const plain = (e: unknown) => {
  const text = String((e as Error)?.message ?? "");
  if (/reject|denied|declin|abort|cancel/i.test(text)) return "The request was declined in the wallet. Nothing was sent.";
  if (/failed to fetch|networkerror|load failed/i.test(text)) return "The Starknet node did not answer. Check your connection, or choose another node in Settings.";
  return text || "Something went wrong.";
};

/** Sends calls through the connected wallet and reports each stage in one status line. */
export function useSend(net: NetId) {
  const [note, setNote] = useState<Note | null>(null);
  const fail = (e: unknown) => setNote({ kind: "error", text: plain(e) });
  const send = async (label: string, wallet: ConnectedWallet | null, calls: WalletCall[]): Promise<string> => {
    if (!wallet) throw new Error("Connect a wallet first.");
    setNote({ kind: "busy", text: `${label}: confirm in your wallet` });
    const hash = await wallet.execute(calls);
    setNote({ kind: "busy", text: `${label}: waiting for Starknet`, tx: hash });
    await waitFor(net, hash);
    setNote({ kind: "ok", text: `${label}: done.`, tx: hash });
    return hash;
  };
  return { note, setNote, send, fail, busy: note?.kind === "busy" };
}

/** Mainnet and Testnet. */
export function NetToggle({ net, onChange }: { net: NetId; onChange: (n: NetId) => void }) {
  return (
    <span data-net={net} className="inline-flex rounded-full border border-line-2 p-0.5">
      {NET_IDS.map((id) => (
        <button key={id} type="button" data-net-option={id} aria-pressed={net === id} onClick={() => onChange(id)} className={`mono h-7 rounded-full px-3 text-[10px] uppercase tracking-[0.08em] transition-colors duration-150 ${net === id ? "bg-ink text-bg" : "text-ink-2"}`}>
          {NETWORKS[id].label}
        </button>
      ))}
    </span>
  );
}

/** A thin meter: how many of a tree's one-time keys have signed. */
export function KeyMeter({ used, total, low }: { used: number; total: number; low?: boolean }) {
  return (
    <div data-key-meter data-used={used} data-total={total}>
      <div className="flex items-baseline justify-between">
        <span className="label">One-time keys used</span>
        <span className="fig text-[13px] text-ink">
          {used} <span className="text-ink-3">/ {total}</span>
        </span>
      </div>
      <div className="track mt-2.5" role="meter" aria-valuemin={0} aria-valuemax={total} aria-valuenow={used} aria-label="One-time keys used">
        <i style={{ width: `${total ? Math.min(100, (used / total) * 100) : 0}%`, background: low ? "var(--color-coral)" : undefined }} />
      </div>
    </div>
  );
}

export function Bar({ value }: { value: number }) {
  return (
    <div className="h-1 overflow-hidden bg-line">
      <div className="h-full origin-left bg-accent transition-transform duration-300 ease-out" style={{ transform: `scaleX(${value})` }} />
    </div>
  );
}

export const STEPS = ["Connect wallet", "Create vault", "Deposit", "Done"] as const;

/** The steps across the top. `current` counts from 1. */
export function Rail({ current }: { current: number }) {
  const last = STEPS.length;
  return (
    <ol data-progress data-current={current} className="grid grid-cols-4 gap-1.5 sm:gap-2">
      {STEPS.map((label, k) => {
        const n = k + 1;
        return (
          <li key={label} data-rail-step={n} aria-current={n === current ? "step" : undefined}>
            <Bar value={n < current || (n === last && current === last) ? 1 : n === current ? 0.5 : 0} />
            <div className="mt-2.5 flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:gap-2">
              <span className="mono num text-[10.5px] text-accent sm:text-[11px]">0{n}</span>
              <span className={`font-display text-[11.5px] leading-[1.2] sm:text-[13.5px] md:text-[14.5px] ${n <= current ? "text-ink" : "text-ink-3"}`}>{label}</span>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

export function Panel({ n, title, state, summary, children }: { n: number; title: string; state: "done" | "now" | "next"; summary?: ReactNode; children?: ReactNode }) {
  return (
    <section data-step-panel={n} data-state={state} className={`frame ${state === "next" ? "opacity-50" : ""}`}>
      <header className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 md:px-6">
        <div className="flex items-center gap-3.5">
          <span className={`mono num grid h-6 w-6 place-items-center rounded-[3px] text-[11px] ${state === "done" ? "bg-accent text-[#2a1f1c]" : state === "now" ? "bg-ink text-bg" : "border border-line text-ink-3"}`}>
            {state === "done" ? <Check size={12} weight="bold" /> : n}
          </span>
          <h2 className="text-[19px]">{title}</h2>
        </div>
        {state === "done" ? <div data-step-summary className="mono min-w-0 text-[12px] text-ink-2">{summary}</div> : null}
      </header>
      {state === "now" ? <div className="border-t border-line px-5 py-5 md:px-6 md:py-6">{children}</div> : null}
    </section>
  );
}

/** A value with a copy button, on one line. */
export function CopyText({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="link mono inline-flex items-center gap-1.5 text-[12px]"
      aria-label={`Copy ${label}`}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1400);
        });
      }}
    >
      {done ? "Copied" : "Copy"}
    </button>
  );
}
