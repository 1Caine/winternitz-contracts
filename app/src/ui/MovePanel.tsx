// Moving funds from a vault on the first contract to Vault v2, in one wallet transaction:
// the v1 vault pays out to the wallet, and the same transaction deposits it into the v2 vault.
// If any step fails, all of them are undone. The two vaults use different key trees of the same
// 24 words, and each tree only ever signs for its own contract.
import { useState } from "react";
import { NETWORKS, type NetId } from "@/config";
import { vaultAt } from "@/lib/settings";
import { formatUnits, parseUnits } from "@/lib/units";
import { NO_RECORD, accountOf, adoptTree, depositBlock, knowsTree, loadVault, locateVault, signWithdrawal, type VaultState } from "@/lib/vault/chain";
import { migrateCalls } from "@/lib/vault/gen";
import { saveVault, type VaultRecord } from "@/lib/vault/registry";
import { holdTree } from "@/lib/vault/session";
import type { ConnectedWallet } from "@/lib/wallet";
import { wots } from "@/lib/wots/client";
import { SIZES, restoreTree, sizesFrom, type RestoreStep } from "@/lib/wots/restore";
import { CoinFor } from "./Coin";
import { PhraseSource } from "./PhraseSource";
import { StatusLine, field, useSend } from "./parts";

const same = (a: string, b: string) => BigInt(a) === BigInt(b);

export function MovePanel({ net, rec, wallet, state, onDone }: { net: NetId; rec: VaultRecord; wallet: ConnectedWallet | null; state: VaultState; onDone: () => void }) {
  const tokens = state.tokens;
  const firstHeld = Math.max(0, state.balances.findIndex((b) => b > 0n));
  const [ti, setTi] = useState(firstHeld);
  const [text, setText] = useState("");
  const [step, setStep] = useState<RestoreStep | null>(null);
  const [moved, setMoved] = useState<string | null>(null);
  const { note, setNote, send, fail, busy } = useSend(net);
  const token = tokens[ti];
  const held = state.balances[ti] ?? 0n;
  const f = (v: bigint) => formatUnits(v, token.decimals, token.decimals);

  const move = async (m: string) => {
    let v1Sid: string | null = null;
    let v2Sid: string | null = null;
    let keep2 = false;
    try {
      if (!wallet) throw new Error("Connect a wallet first. It relays the move and pays the network fee.");
      const amount = parseUnits(text, token.decimals);
      if (!amount) throw new Error("Enter an amount above zero.");
      if (amount > held) throw new Error(`The vault holds ${f(held)} ${token.symbol}.`);
      const v2Vault = vaultAt(net, 2);
      if (!v2Vault) throw new Error("No Vault v2 contract is set up in this app.");

      // The v1 vault's current tree, from the v1 key path.
      setNote({ kind: "busy", text: "Rebuilding this vault's keys" });
      const one = await restoreTree(m, accountOf(1), locateVault(net, 1), setStep, sizesFrom(rec.first?.h));
      v1Sid = one.tree.sid;
      if (!one.found || !same(one.first.keyId, rec.id)) throw new Error("That phrase belongs to a different vault.");
      if (!knowsTree(one.tree.keyId)) throw new Error(NO_RECORD);

      // The v2 vault of the same phrase, from the v2 key path: the one already on chain, or a new first tree.
      setNote({ kind: "busy", text: "Building the Vault v2 keys" });
      const two = await restoreTree(m, accountOf(2), locateVault(net, 2), setStep, SIZES);
      v2Sid = two.tree.sid;
      setStep(null);
      const v2Id = two.first.keyId;

      // Vault v2 must be able to take the deposit before a one-time key of the old vault is spent on it.
      const target = await loadVault(net, 2, v2Id);
      const k = target.tokens.findIndex((t) => same(t.address, token.address));
      if (k < 0) throw new Error(`Vault v2 does not take ${token.symbol}.`);
      const block = depositBlock(target, k, token, amount, (v) => formatUnits(v, token.decimals));
      if (block) throw new Error(block);

      setNote({ kind: "busy", text: "Signing in your browser" });
      const signed = await signWithdrawal(net, 1, one.tree, rec.id, token, wallet.address, amount);
      const calls = migrateCalls({ v1Withdraw: signed.calls[0], v1Tree: one.tree, v2Vault, v2VaultId: v2Id, v2Tree: { account: two.tree.account, pubSeed: two.first.pubSeed, root: two.first.root, h: two.first.h }, open: !target.exists, token: token.address, amount });
      await send(`Move ${text} ${token.symbol} to Vault v2`, wallet, calls);

      // The v2 vault was opened by this transaction with a tree that had signed nothing.
      if (!target.exists) adoptTree(two.tree.keyId);
      saveVault({ net, contract: v2Vault, id: v2Id, created: new Date().toISOString(), first: { pubSeed: two.first.pubSeed, root: two.first.root, h: two.first.h }, sealed: rec.sealed });
      holdTree(net, v2Id, { tree: two.tree, index: two.index });
      keep2 = true;
      setMoved(`${text} ${token.symbol}`);
      setText("");
      onDone();
    } catch (e) {
      setStep(null);
      fail(e);
    } finally {
      if (v1Sid) void wots.close(v1Sid);
      if (v2Sid && !keep2) void wots.close(v2Sid);
    }
  };

  return (
    <div data-move>
      <p className="max-w-[64ch] text-[13.5px] text-ink-2">
        One transaction pays this vault out and deposits the same amount into your Vault v2 vault, and if any part of it fails nothing moves. The new vault comes from the same 24 words, with its own key trees, so your backup stays the same.
      </p>
      <div className="mt-4 flex flex-wrap gap-2">
        {tokens.map((t, k) => (
          <button key={t.address} type="button" data-token={t.symbol} aria-pressed={k === ti} onClick={() => { setTi(k); setText(""); }} className={`mono inline-flex h-9 items-center gap-2 rounded-full border pl-2 pr-4 text-[12px] transition-colors duration-150 ${k === ti ? "border-accent/60 bg-accent/10 text-ink" : "border-line-2 text-ink-2"}`}>
            <CoinFor of={t.symbol} size={20} />
            {t.symbol}
          </button>
        ))}
      </div>
      <label className="relative mt-4 block max-w-[420px]">
        <span className="sr-only">Amount</span>
        <input data-bare data-move-amount inputMode="decimal" placeholder="0.0" enterKeyHint="done" className={`${field} mono pr-28`} value={text} onChange={(e) => setText(e.target.value.replace(",", "."))} />
        <button type="button" data-move-all className="mono absolute right-3 top-1/2 -translate-y-1/2 text-[11px] uppercase tracking-[0.08em] text-accent-2" onClick={() => setText(f(held).replace(/,/g, ""))}>
          All {token.symbol}
        </button>
      </label>
      <p className="mono mt-3 text-[11.5px] text-ink-3">The move uses one of this vault&apos;s one-time keys and is free of vault fees. {NETWORKS[net].name} charges its usual network fee.</p>
      <div className="mt-4">
        <PhraseSource sealed={rec.sealed} cta="Move to Vault v2" disabled={busy || !wallet || !text} onPhrase={(m) => move(m)} />
      </div>
      {!wallet ? <p className="mt-3 text-[12.5px] text-ink-3">Connect a wallet first. It relays the move and pays the network fee.</p> : null}
      {step ? <p className="mono mt-3 text-[11.5px] text-ink-3">Building {2 ** step.h} one-time keys, {Math.round(step.progress * 100)}%</p> : null}
      {moved ? <p data-move-done className="mt-3 text-[13px] text-ink">{moved} is now in your Vault v2 vault, listed on this page.</p> : null}
      <StatusLine note={note} net={net} />
    </div>
  );
}
