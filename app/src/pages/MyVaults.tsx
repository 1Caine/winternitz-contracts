import { useCallback, useEffect, useState } from "react";
import { NETWORKS, type Gen, type NetId } from "@/config";
import { contractUrl } from "@/lib/rpc";
import { href } from "@/lib/route";
import { genOfContract, tokensAt, useSettings, vaultAt } from "@/lib/settings";
import { formatUnits, isAddress, parseUnits, shortAddr } from "@/lib/units";
import { NO_RECORD, accountOf, adoptTree, knowsTree, loadStake, loadVault, locateVault, quoteFor, signRotation, signWithdrawal, type Stake, type VaultState } from "@/lib/vault/chain";
import { minReceived } from "@/lib/vault/gen";
import { dropSealed, forgetVault, saveVault, useVaults, type VaultRecord } from "@/lib/vault/registry";
import { holdTree, lockTree, treeKey, useSession, type Unlocked } from "@/lib/vault/session";
import { downloadBackup, type Backup } from "@/lib/wots/backup";
import { wots } from "@/lib/wots/client";
import { RARE_SIZES, SIZES, restoreTree, sizesFrom, type RestoreStep } from "@/lib/wots/restore";
import type { ConnectedWallet } from "@/lib/wallet";
import { CoinFor } from "@/ui/Coin";
import { DepositForm } from "@/ui/DepositForm";
import { FeeLine } from "@/ui/FeeLine";
import { ArrowRight, ArrowUpRight } from "@/ui/Icons";
import { LiveMark } from "@/ui/Mark";
import { MovePanel } from "@/ui/MovePanel";
import { PhraseSource } from "@/ui/PhraseSource";
import { StakePanel } from "@/ui/StakePanel";
import { KeyMeter, StatusLine, field, useSend } from "@/ui/parts";

const same = (a: string, b: string) => BigInt(a) === BigInt(b);
type Action = "deposit" | "withdraw" | "rotate" | "stake" | "move" | "backup" | null;

function Progress({ step }: { step: RestoreStep | null }) {
  if (!step) return null;
  return (
    <div className="mt-4">
      <div className="text-[12.5px] text-ink-2">{step.index === 0 ? `Checking the ${2 ** step.h} key tree` : `Following the vault to its current key tree (tree ${step.index + 1})`}</div>
      <div className="mt-2 h-1 overflow-hidden bg-line">
        <div className="h-full origin-left bg-accent transition-transform duration-200 ease-out" style={{ transform: `scaleX(${Math.max(0.02, step.progress)})` }} />
      </div>
    </div>
  );
}

/**
 * Rebuilds the vault's current key tree from the phrase, under the key path of the vault's own
 * contract generation, and checks that the phrase really is this vault's.
 */
async function unlockVault(net: NetId, gen: Gen, rec: VaultRecord, mnemonic: string, onStep: (s: RestoreStep | null) => void): Promise<Unlocked> {
  try {
    const r = await restoreTree(mnemonic, accountOf(gen), locateVault(net, gen), onStep, sizesFrom(rec.first?.h));
    if (!same(r.first.keyId, rec.id)) {
      await wots.close(r.tree.sid);
      throw new Error("That phrase belongs to a different vault.");
    }
    return { tree: r.tree, index: r.index };
  } finally {
    onStep(null);
  }
}

function VaultCard({ rec, net, gen, wallet, unlocked }: { rec: VaultRecord; net: NetId; gen: Gen; wallet: ConnectedWallet | null; unlocked: Unlocked | null }) {
  const tokens = tokensAt(net, gen);
  const canMove = gen === 1 && Boolean(vaultAt(net, 2));
  const [state, setState] = useState<VaultState | null>(null);
  const [stake, setStake] = useState<Stake | null>(null);
  const [failed, setFailed] = useState(false);
  const [action, setAction] = useState<Action>(null);
  const [step, setStep] = useState<RestoreStep | null>(null);
  const [ti, setTi] = useState(0);
  const [amount, setAmount] = useState("");
  const [recipient, setRecipient] = useState("");
  const [last, setLast] = useState<{ leaf: number; felts: number } | null>(null);
  const [confirmForget, setConfirmForget] = useState(false);
  const { note, setNote, send, fail, busy } = useSend(net);

  const refresh = useCallback(async () => {
    try {
      const next = await loadVault(net, gen, rec.id);
      setState(next);
      setFailed(false);
      // The connected wallet's stake on this vault decides the fee it pays.
      setStake(gen === 2 && next.exists && next.v2?.wots.token && wallet ? await loadStake(net, rec.id, wallet.address).catch(() => null) : null);
    } catch {
      setFailed(true);
    }
  }, [net, gen, rec.id, wallet]);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  // Balances are read again when a lost connection comes back.
  useEffect(() => {
    window.addEventListener("online", refresh);
    return () => window.removeEventListener("online", refresh);
  }, [refresh]);
  useEffect(() => {
    if (wallet && !recipient) setRecipient(wallet.address);
  }, [wallet, recipient]);

  const exists = Boolean(state?.exists);
  const total = exists ? 2 ** state!.h : rec.first ? 2 ** rec.first.h : 0;
  const used = exists ? state!.nextLeaf : 0;
  const token = tokens[ti];
  // The vault is on chain but this browser has never followed its current tree, for example after a
  // restore on a new device. Withdrawals wait for a rotation then.
  const stranger = Boolean(exists && unlocked && !knowsTree(unlocked.tree.keyId));
  const stale = Boolean(exists && unlocked && !same(unlocked.tree.root, state!.root));
  // What the typed withdrawal would pay on Vault v2, from the contract's numbers read with the vault.
  const typed = amount ? parseUnits(amount, token.decimals) : null;
  const discount = stake?.discountBps ?? 0;
  let quote: ReturnType<typeof quoteFor> = null;
  try {
    quote = state?.v2 && typed && typed <= (state.balances[ti] ?? 0n) ? quoteFor(state, ti, typed, discount) : null;
  } catch {
    quote = null;
  }

  const unlock = async (m: string, b: Backup | null) => {
    const u = await unlockVault(net, gen, rec, m, setStep);
    holdTree(net, rec.id, u);
    if (b && !rec.sealed) saveVault({ ...rec, sealed: b });
  };

  const withdraw = async () => {
    try {
      if (!unlocked) throw new Error("Unlock the vault first.");
      const value = parseUnits(amount, token.decimals);
      if (!value) throw new Error("Enter an amount above zero.");
      const held = state?.balances[ti] ?? 0n;
      if (value > held) throw new Error(`The vault holds ${formatUnits(held, token.decimals)} ${token.symbol}.`);
      const to = recipient.trim();
      if (!isAddress(to)) throw new Error("Enter a Starknet address for the recipient.");
      if (!wallet) throw new Error("Connect a wallet first. It pays the network fee.");
      setNote({ kind: "busy", text: "Signing in your browser" });
      const signed = await signWithdrawal(net, gen, unlocked.tree, rec.id, token, to, value, gen === 2 ? wallet.address : null);
      setLast({ leaf: signed.leaf, felts: signed.felts });
      await send(`Withdraw ${amount} ${token.symbol}`, wallet, signed.calls);
      setAmount("");
      await refresh();
    } catch (e) {
      fail(e);
    }
  };

  const rotate = async (m: string) => {
    try {
      if (!wallet) throw new Error("Connect a wallet first. It pays the network fee.");
      const now = await unlockVault(net, gen, rec, m, setStep);
      setNote({ kind: "busy", text: "Building the next key tree" });
      // The next tree comes from the same key path as the vault's contract, never from the other one.
      const next = await wots.open(m, accountOf(gen), now.index + 1, now.tree.h, (progress) => setStep({ h: now.tree.h, index: now.index + 1, progress }));
      setStep(null);
      setNote({ kind: "busy", text: "Signing the rotation in your browser" });
      const calls = await signRotation(net, gen, now.tree, rec.id, next);
      await send("Rotate keys", wallet, calls);
      // The new tree was derived here and has signed nothing yet.
      adoptTree(next.keyId);
      await wots.close(now.tree.sid);
      holdTree(net, rec.id, { tree: next, index: now.index + 1 });
      setAction(null);
      await refresh();
    } catch (e) {
      setStep(null);
      fail(e);
    }
  };

  const tab = (a: Exclude<Action, null>, label: string, on = true) => (
    <button
      type="button"
      data-action={a}
      disabled={!on}
      aria-pressed={action === a}
      onClick={() => { setAction(action === a ? null : a); setNote(null); }}
      className={`mono h-9 rounded-full border px-4 text-[11px] uppercase tracking-[0.08em] transition-colors duration-150 disabled:opacity-40 ${action === a ? "border-accent/60 bg-accent/10 text-ink" : "border-line-2 text-ink-2"}`}
    >
      {label}
    </button>
  );

  return (
    <article data-vault={rec.id} data-vault-leaf={state ? used : undefined} className="frame">
      <header className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 md:px-6">
        <div className="flex items-center gap-3">
          <LiveMark size={15} tone={exists ? "accent" : "quiet"} />
          <span className="mono text-[13px] text-ink" title={rec.id}>
            Vault {shortAddr(rec.id, 8, 6)}
          </span>
          {vaultAt(net, 2) ? (
            <span data-vault-gen={gen} className="pin pin-dark border border-line-2" title={gen === 2 ? "On the Vault v2 contract" : "On the first vault contract"}>
              v{gen}
            </span>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span data-vault-status className={exists ? "pin" : "pin pin-dark border border-line-2"}>{state ? (exists ? "Open" : "Not opened yet") : failed ? "No answer" : "Reading"}</span>
          {unlocked ? (
            <button type="button" data-vault-lock className="pin pin-dark border border-accent/50" title="Lock" onClick={() => lockTree(net, rec.id)}>
              Unlocked, lock
            </button>
          ) : (
            <span className="pin pin-dark border border-line-2">Locked</span>
          )}
        </div>
      </header>

      <dl className={`grid border-t border-line ${tokens.length === 4 ? "grid-cols-2 sm:grid-cols-4" : "grid-cols-3"}`}>
        {tokens.map((t, i) => (
          <div key={t.address} data-balance={t.symbol} className={`min-w-0 px-4 py-5 md:px-6 ${tokens.length === 4 ? `${i % 2 ? "border-l border-line" : ""} ${i > 1 ? "border-t border-line sm:border-t-0" : ""} ${i === 2 ? "sm:border-l" : ""}` : i ? "border-l border-line" : ""}`}>
            <dt className="label flex items-center gap-2">
              <CoinFor of={t.symbol} size={16} />
              {t.symbol}
            </dt>
            <dd className="fig mt-3 truncate text-[22px] text-ink md:text-[28px]">{state ? formatUnits(state.balances[i] ?? 0n, t.decimals, 4) : "..."}</dd>
          </div>
        ))}
      </dl>

      <div className="border-t border-line px-5 py-5 md:px-6">
        <KeyMeter used={used} total={total} low={state?.low} />
        {state?.low ? <p className="mt-3 text-[12.5px] text-coral-2">More than 90% of this key tree is used. Rotate to a new tree before it runs out.</p> : null}
        {failed ? <p className="mt-3 text-[12.5px] text-coral-2">The Starknet node did not answer. Check your connection, or choose another node in Settings.</p> : null}
      </div>

      <div className="flex flex-wrap gap-2 border-t border-line px-5 py-4 md:px-6">
        {tab("deposit", "Deposit")}
        {tab("withdraw", "Withdraw", exists)}
        {tab("rotate", "Rotate keys", exists)}
        {gen === 2 ? tab("stake", "Stake $WOTS", exists) : null}
        {canMove ? tab("move", "Move to v2", exists && state!.balances.some((b) => b > 0n)) : null}
        {tab("backup", "Backup")}
      </div>

      {action ? (
        <div data-action-panel={action} className="border-t border-line px-5 py-5 md:px-6 md:py-6">
          {action === "deposit" ? <DepositForm net={net} gen={gen} wallet={wallet} vaultId={rec.id} first={rec.first} state={state} onDone={refresh} /> : null}

          {action === "withdraw" ? (
            !unlocked || stale ? (
              <div>
                <p className="mb-4 text-[13.5px] text-ink-2">{stale ? "The vault has moved to a newer key tree. Unlock it again." : "Unlock the vault to sign a withdrawal. The keys are rebuilt in this tab and forgotten when you close it."}</p>
                <PhraseSource sealed={rec.sealed} cta="Unlock" onPhrase={unlock} />
                <Progress step={step} />
              </div>
            ) : stranger ? (
              <div data-vault-stranger>
                <p className="rounded-[4px] border border-coral/40 bg-coral/10 p-4 text-[13px] text-coral-2">{NO_RECORD}</p>
                <button type="button" className="btn btn-ghost mt-4" onClick={() => setAction("rotate")}>
                  Rotate keys
                </button>
              </div>
            ) : (
              <div>
                <div className="flex flex-wrap gap-2">
                  {tokens.map((t, k) => (
                    <button key={t.address} type="button" data-withdraw-token={t.symbol} aria-pressed={k === ti} onClick={() => setTi(k)} className={`mono inline-flex h-9 items-center gap-2 rounded-full border pl-2 pr-4 text-[12px] transition-colors duration-150 ${k === ti ? "border-accent/60 bg-accent/10 text-ink" : "border-line-2 text-ink-2"}`}>
                      <CoinFor of={t.symbol} size={20} />
                      {t.symbol}
                    </button>
                  ))}
                </div>
                <div className="mt-4 grid gap-3">
                  <label className="relative block">
                    <span className="sr-only">Amount</span>
                    <input data-bare data-withdraw-amount inputMode="decimal" placeholder="0.0" className={`${field} mono pr-28`} value={amount} onChange={(e) => setAmount(e.target.value.replace(",", "."))} />
                    <button type="button" className="mono absolute right-3 top-1/2 -translate-y-1/2 text-[11px] uppercase tracking-[0.08em] text-accent-2" onClick={() => setAmount(formatUnits(state?.balances[ti] ?? 0n, token.decimals, token.decimals).replace(/,/g, ""))}>
                      All {token.symbol}
                    </button>
                  </label>
                  <input data-bare data-withdraw-recipient aria-label="Recipient address" placeholder="Recipient Starknet address" autoCapitalize="none" autoCorrect="off" spellCheck={false} className={`${field} mono text-[16px] md:text-[13px]`} value={recipient} onChange={(e) => setRecipient(e.target.value)} />
                </div>
                <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
                  <button type="button" data-withdraw-go className="btn btn-primary" disabled={busy || !amount} onClick={withdraw}>
                    Sign and withdraw
                  </button>
                  <span className="mono text-[11.5px] text-ink-3">{state ? `${state.withdrawalsLeft} withdrawals left on this tree` : ""}</span>
                </div>
                {gen === 2 && state?.v2 ? <FeeLine token={token} state={state} index={ti} amount={typed} quote={quote} min={quote && typed ? minReceived(quote, typed, Boolean(state.v2.yields[ti])) : null} discountBps={discount} /> : null}
                {!wallet ? <p className="mt-3 text-[12.5px] text-ink-3">Connect a wallet first. It pays the network fee.</p> : null}
                {last ? <p data-last-sig data-leaf={last.leaf} className="mono mt-3 text-[11.5px] text-ink-3">Signed with one-time key {last.leaf}, {last.felts} field elements.</p> : null}
              </div>
            )
          ) : null}

          {action === "rotate" ? (
            <div>
              <p className="mb-4 max-w-[62ch] text-[13.5px] text-ink-2">
                Every key tree runs out. The current tree signs one message that hands the vault to the next tree of the same phrase, with {total} fresh keys. The vault, its address and its funds stay where they are.
                {stranger ? " This browser did not open this vault, so it rotates with the reserved last key, the one key no withdrawal can have used." : ""}
              </p>
              <PhraseSource sealed={rec.sealed} cta="Rotate to a new key tree" disabled={busy || !wallet} onPhrase={(m) => rotate(m)} />
              {!wallet ? <p className="mt-3 text-[12.5px] text-ink-3">Connect a wallet first. It pays the network fee.</p> : null}
              <Progress step={step} />
            </div>
          ) : null}

          {action === "stake" && state ? <StakePanel net={net} vaultId={rec.id} wallet={wallet} state={state} stake={stake} onDone={refresh} /> : null}

          {action === "move" && state ? <MovePanel net={net} rec={rec} wallet={wallet} state={state} onDone={refresh} /> : null}

          {action === "backup" ? (
            <div className="space-y-4 text-[13.5px] text-ink-2">
              {rec.sealed ? (
                <>
                  <p>This browser holds the password-encrypted copy of the recovery phrase. The password alone unlocks the vault here.</p>
                  <div className="flex flex-wrap gap-2.5">
                    <button type="button" data-backup-again className="btn btn-ghost" onClick={() => downloadBackup(rec.sealed!)}>
                      Download backup file
                    </button>
                    <button type="button" className="btn btn-ghost" onClick={() => dropSealed(net, rec.contract, rec.id)}>
                      Remove the copy from this browser
                    </button>
                  </div>
                </>
              ) : (
                <p>No encrypted copy is kept in this browser. Unlock with your backup file or the 24 words. Unlocking with a backup file keeps it here for next time.</p>
              )}
              <div className="border-t border-line pt-4">
                {confirmForget ? (
                  <div className="flex flex-wrap items-center gap-3">
                    <span className="text-coral-2">Remove this vault from the list? The vault and its funds stay on chain. You need the phrase or the backup file to add it back.</span>
                    <button type="button" data-forget-confirm className="btn btn-ghost" onClick={() => { lockTree(net, rec.id); forgetVault(net, rec.contract, rec.id); }}>
                      Remove from this browser
                    </button>
                    <button type="button" className="link" onClick={() => setConfirmForget(false)}>
                      Keep it
                    </button>
                  </div>
                ) : (
                  <button type="button" data-forget className="link text-[13px]" onClick={() => setConfirmForget(true)}>
                    Remove this vault from this browser
                  </button>
                )}
              </div>
            </div>
          ) : null}

          {action !== "deposit" && action !== "stake" && action !== "move" ? <StatusLine note={note} net={net} /> : null}
        </div>
      ) : null}
    </article>
  );
}

function AddVault({ net, onAdded }: { net: NetId; onAdded: () => void }) {
  const [step, setStep] = useState<RestoreStep | null>(null);
  const [miss, setMiss] = useState(false);
  const find = async (m: string, b: Backup | null) => {
    setMiss(false);
    try {
      // The phrase may have opened a vault on either contract. Each is searched under its own key path.
      const gens = ([2, 1] as Gen[]).filter((g) => vaultAt(net, g));
      let any = false;
      for (const g of gens) {
        let r = await restoreTree(m, accountOf(g), locateVault(net, g), setStep, SIZES);
        if (!r.found && !knowsTree(r.tree.keyId)) {
          await wots.close(r.tree.sid);
          r = await restoreTree(m, accountOf(g), locateVault(net, g), setStep, RARE_SIZES);
        }
        if (!r.found && !knowsTree(r.tree.keyId)) {
          await wots.close(r.tree.sid);
          continue;
        }
        any = true;
        saveVault({ net, contract: vaultAt(net, g)!, id: r.first.keyId, created: new Date().toISOString(), first: { pubSeed: r.first.pubSeed, root: r.first.root, h: r.first.h }, sealed: b });
        holdTree(net, r.first.keyId, { tree: r.tree, index: r.index });
      }
      if (!any) return setMiss(true);
      onAdded();
    } finally {
      setStep(null);
    }
  };
  return (
    <div data-add-vault>
      <PhraseSource cta="Find my vault" disabled={step !== null} onPhrase={find} />
      <Progress step={step} />
      {miss ? <p data-add-miss role="alert" className="mt-4 text-[13px] text-coral-2">No vault on {NETWORKS[net].name} was opened with this phrase, at any tree size up to 1,024 keys. Check the network and the phrase.</p> : null}
    </div>
  );
}

export function MyVaults() {
  const { net, vault, vault2 } = useSettings();
  const session = useSession();
  const wallet = session.walletNet === net ? session.wallet : null;
  const all = useVaults();
  const [adding, setAdding] = useState(false);
  // Vaults of both contracts in use, Vault v2 first. A record of any other contract is not shown.
  const mine =
    all
      ?.filter((v) => v.net === net)
      .map((rec) => ({ rec, gen: genOfContract(net, rec.contract) }))
      .filter((x): x is { rec: VaultRecord; gen: Gen } => x.gen !== null)
      .sort((a, b) => b.gen - a.gen) ?? null;

  return (
    <div data-my-vaults>
      <div className="space-y-5">
        {mine === null ? (
          <div className="frame h-[236px] animate-pulse" aria-hidden />
        ) : mine.length === 0 ? (
          <div data-empty className="frame px-6 py-10 md:px-10 md:py-14">
            <h2 className="text-[26px] leading-[1.15]">No vaults in this browser yet</h2>
            <p className="mt-3 max-w-[56ch] text-[14.5px] text-ink-2">A vault you open here is listed on this page. One opened elsewhere, on the hosted site or in another copy of this app, can be added with its backup file or its 24 words.</p>
            <div className="mt-6 flex flex-wrap gap-2.5">
              <a href={href("open")} className="btn btn-primary">
                Open a Vault <ArrowRight size={14} />
              </a>
              <button type="button" data-add-open className="btn btn-ghost" onClick={() => setAdding(true)}>
                Add an existing vault
              </button>
            </div>
          </div>
        ) : (
          mine.map(({ rec, gen }) => <VaultCard key={`${net}:${rec.contract}:${rec.id}`} rec={rec} net={net} gen={gen} wallet={wallet} unlocked={session.trees[treeKey(net, rec.id)] ?? null} />)
        )}
      </div>

      <div className="mt-6">
        {adding ? (
          <div className="frame px-5 py-5 md:px-6 md:py-6">
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-[19px]">Add an existing vault</h2>
              <button type="button" className="link text-[13px]" onClick={() => setAdding(false)}>
                Close
              </button>
            </div>
            <p className="mb-5 mt-2 max-w-[62ch] text-[13.5px] text-ink-2">The vault is found from the phrase alone. There is no tree size to pick.</p>
            <AddVault net={net} onAdded={() => setAdding(false)} />
          </div>
        ) : mine && mine.length > 0 ? (
          <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
            <a href={href("open")} className="btn btn-ghost">
              Open another vault <ArrowRight size={14} />
            </a>
            <button type="button" data-add-open className="link text-[13px]" onClick={() => setAdding(true)}>
              Add an existing vault
            </button>
          </div>
        ) : null}
      </div>

      <p className="mt-8 max-w-[70ch] text-[12.5px] text-ink-3">
        This list lives in this browser. It holds vault ids and, if you chose it, an encrypted backup that your password opens. Balances and key counts are read from{" "}
        <a href={contractUrl(net, vault)} target="_blank" rel="noreferrer" className="link inline-flex items-center gap-1">
          the contract <ArrowUpRight size={11} />
        </a>{" "}
        {vault2 ? (
          <>
            and{" "}
            <a href={contractUrl(net, vault2)} target="_blank" rel="noreferrer" className="link inline-flex items-center gap-1">
              the Vault v2 contract <ArrowUpRight size={11} />
            </a>{" "}
          </>
        ) : null}
        on {NETWORKS[net].name}.
      </p>
    </div>
  );
}
