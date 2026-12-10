import { useCallback, useEffect, useRef, useState } from "react";
import { NETWORKS, type Gen, type NetId } from "@/config";
import { contractUrl } from "@/lib/rpc";
import { go, href } from "@/lib/route";
import { setNet, tokensAt, useSettings, vaultAt } from "@/lib/settings";
import { formatUnits, shortAddr } from "@/lib/units";
import { accountOf, adoptTree, knowsTree, loadVault, locateVault, type VaultState } from "@/lib/vault/chain";
import { saveVault, useVaults, type FirstTree } from "@/lib/vault/registry";
import { holdTree, signIn, signOut, useSession } from "@/lib/vault/session";
import { MIN_PASSWORD, downloadBackup, sealPhrase, type Backup } from "@/lib/wots/backup";
import { wots, type KeyTree } from "@/lib/wots/client";
import { DEFAULT_H, RARE_SIZES, SIZES, restoreTree, type RestoreStep } from "@/lib/wots/restore";
import { DepositForm } from "@/ui/DepositForm";
import { FeeTerms } from "@/ui/FeeLine";
import { ArrowRight, Check } from "@/ui/Icons";
import { LiveMark } from "@/ui/Mark";
import { PhraseSource } from "@/ui/PhraseSource";
import { WalletPicker, rememberWallet } from "@/ui/WalletPicker";
import { Bar, NetToggle, Panel, Rail, field } from "@/ui/parts";

type Made = { id: string; first: FirstTree };
const SIZE_OPTIONS = [
  { h: 4, keys: 16 },
  { h: 6, keys: 64 },
  { h: 8, keys: 256 },
];

function CreateVault({ net, gen, vault, onMade, onRestore }: { net: NetId; gen: Gen; vault: string; onMade: (m: Made) => void; onRestore: () => void }) {
  const [phrase, setPhrase] = useState<string | null>(null);
  const [h, setH] = useState(DEFAULT_H);
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [keep, setKeep] = useState(true);
  const [saved, setSaved] = useState(false);
  const [backup, setBackup] = useState<Backup | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tree = useRef<KeyTree | null>(null);
  const handed = useRef(false);

  useEffect(() => {
    let live = true;
    wots
      .mnemonic()
      .then((m) => live && setPhrase(m))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
      // A tree that never became a vault is dropped with the page.
      if (tree.current && !handed.current) void wots.close(tree.current.sid);
    };
  }, []);

  const ensureTree = async (): Promise<KeyTree> => {
    if (!phrase) throw new Error("The recovery phrase is not ready yet.");
    if (tree.current?.h === h && tree.current.account === accountOf(gen)) return tree.current;
    if (tree.current) await wots.close(tree.current.sid);
    setProgress(0);
    try {
      // A new vault is opened on the newest contract the app knows, under that contract's own key path.
      tree.current = await wots.open(phrase, accountOf(gen), 0, h, setProgress);
      return tree.current;
    } finally {
      setProgress(null);
    }
  };

  const words = phrase?.split(" ") ?? [];
  const pwOk = pw.length >= MIN_PASSWORD && pw === pw2;
  const working = progress !== null;

  const download = async () => {
    setError(null);
    try {
      const t = await ensureTree();
      const b = await sealPhrase(phrase!, pw, { network: NETWORKS[net].name, vaultId: t.keyId });
      downloadBackup(b);
      setBackup(b);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const create = async () => {
    setError(null);
    try {
      const t = await ensureTree();
      const first = { pubSeed: t.pubSeed, root: t.root, h: t.h };
      // The phrase was made in this page a moment ago, so no other device can have signed with this
      // tree. This browser therefore knows everything the tree will ever sign.
      adoptTree(t.keyId);
      saveVault({ net, contract: vault, id: t.keyId, created: new Date().toISOString(), first, sealed: keep ? backup : null });
      holdTree(net, t.keyId, { tree: t, index: 0 });
      handed.current = true;
      setPhrase(null);
      setPw("");
      setPw2("");
      onMade({ id: t.keyId, first });
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <div data-create>
      <div className="label">Recovery phrase</div>
      <p className="mt-2 max-w-[62ch] text-[13.5px] text-ink-2">These 24 words are the vault. They were made in this page and never leave it. Write them on paper, in order.</p>
      <ol data-phrase translate="no" className="mono mt-4 grid min-h-[168px] grid-cols-3 gap-x-4 gap-y-2 rounded-[4px] border border-line bg-bg/60 p-4 text-[12.5px] text-ink sm:grid-cols-4 md:grid-cols-6">
        {words.map((w, i) => (
          <li key={i} className="flex gap-2">
            <span className="num w-5 shrink-0 text-right text-ink-3">{i + 1}</span>
            <span>{w}</span>
          </li>
        ))}
      </ol>

      <div className="label mt-7">Encrypted backup file</div>
      <p className="mt-2 max-w-[62ch] text-[13.5px] text-ink-2">A second copy of the phrase, locked with a password you choose. Keep the file anywhere. Without the password it is noise.</p>
      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <input data-bare type="password" aria-label="Backup password" placeholder={`Password, ${MIN_PASSWORD} characters or more`} autoComplete="new-password" className={field} value={pw} onChange={(e) => { setPw(e.target.value); setBackup(null); setSaved(false); }} />
        <input data-bare type="password" aria-label="Repeat the password" placeholder="Repeat the password" autoComplete="new-password" className={field} value={pw2} onChange={(e) => { setPw2(e.target.value); setBackup(null); setSaved(false); }} />
      </div>
      {pw2 && pw !== pw2 ? <p className="mt-2 text-[12.5px] text-coral-2">The two passwords differ.</p> : null}
      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-3">
        <button type="button" data-backup-download className={`btn ${backup ? "btn-ghost" : "btn-primary"}`} disabled={!phrase || !pwOk || working} onClick={download}>
          {backup ? "Download again" : "Download backup file"}
        </button>
        {backup ? (
          <span data-backup-saved className="mono flex items-center gap-2 text-[12px] text-accent-2">
            <Check size={13} weight="bold" /> Downloaded
          </span>
        ) : null}
      </div>
      <label className="mt-4 flex cursor-pointer items-start gap-3 text-[13px] text-ink-2">
        <input type="checkbox" className="mt-[3px] h-4 w-4 accent-[#fed0ad]" checked={keep} onChange={(e) => setKeep(e.target.checked)} />
        <span>Keep the encrypted copy in this browser too, so the password alone unlocks the vault here.</span>
      </label>

      <details className="mt-6 border-t border-line pt-4">
        <summary className="mono cursor-pointer text-[11px] uppercase tracking-[0.08em] text-ink-3">Key tree size: {2 ** h} one-time keys</summary>
        <p className="mt-3 max-w-[62ch] text-[12.5px] text-ink-2">Every withdrawal uses one key, and the last key hands the vault to a fresh tree from the same phrase. 64 suits most people.</p>
        <div className="mt-3 flex flex-wrap gap-2">
          {SIZE_OPTIONS.map((o) => (
            <button key={o.h} type="button" data-size={o.h} aria-pressed={h === o.h} disabled={working} onClick={() => { setH(o.h); setBackup(null); setSaved(false); }} className={`mono h-9 rounded-full border px-4 text-[12px] transition-colors duration-150 ${h === o.h ? "border-accent/60 bg-accent/10 text-ink" : "border-line-2 text-ink-2"}`}>
              {o.keys} keys
            </button>
          ))}
        </div>
      </details>

      <label className={`mt-6 flex items-start gap-3 border-t border-line pt-5 text-[13.5px] ${backup ? "cursor-pointer text-ink" : "text-ink-3"}`}>
        <input data-confirm-saved type="checkbox" className="mt-[3px] h-4 w-4 accent-[#fed0ad]" disabled={!backup} checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <span>I wrote down the 24 words and saved the backup file. If I lose both, nobody can open this vault.</span>
      </label>

      {working ? (
        <div className="mt-5">
          <div className="text-[12.5px] text-ink-2">Building {2 ** h} one-time keys in your browser</div>
          <div className="mt-2">
            <Bar value={Math.max(0.02, progress ?? 0)} />
          </div>
        </div>
      ) : null}
      {error ? (
        <p role="alert" className="mt-4 text-[13px] text-coral-2">
          {error}
        </p>
      ) : null}

      <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-3">
        <button type="button" data-create-go className="btn btn-primary" disabled={!backup || !saved || working} onClick={create}>
          Create vault <ArrowRight size={14} />
        </button>
        <button type="button" data-restore-open className="link text-[13px]" onClick={onRestore}>
          I already have a vault
        </button>
      </div>
    </div>
  );
}

function RestoreVault({ net, gen, vault, onMade, onBack }: { net: NetId; gen: Gen; vault: string; onMade: (m: Made) => void; onBack: () => void }) {
  const [step, setStep] = useState<RestoreStep | null>(null);
  const [miss, setMiss] = useState<"standard" | "all" | null>(null);
  // Held only between a miss at the standard sizes and the wider search, then dropped.
  const kept = useRef<{ m: string; b: Backup | null } | null>(null);

  const find = async (m: string, b: Backup | null, sizes: number[] = SIZES) => {
    setMiss(null);
    try {
      // An older vault of the same phrase lives on the first contract, under its own key path.
      const v1 = gen === 2 ? vaultAt(net, 1) : null;
      const older = v1 ? await restoreTree(m, accountOf(1), locateVault(net, 1), setStep, sizes) : null;
      if (older?.found) {
        saveVault({ net, contract: v1!, id: older.first.keyId, created: new Date().toISOString(), first: { pubSeed: older.first.pubSeed, root: older.first.root, h: older.first.h }, sealed: b });
        holdTree(net, older.first.keyId, { tree: older.tree, index: older.index });
      } else if (older) await wots.close(older.tree.sid);
      const r = await restoreTree(m, accountOf(gen), locateVault(net, gen), setStep, sizes);
      const rec = { net, contract: vault, id: r.first.keyId, created: new Date().toISOString(), first: { pubSeed: r.first.pubSeed, root: r.first.root, h: r.first.h }, sealed: b };
      if (older?.found && !r.found) {
        // Only the older vault exists. It is in the list now, where it can be used or moved to Vault v2.
        await wots.close(r.tree.sid);
        kept.current = null;
        go("vaults");
        return;
      }
      if (r.found) {
        saveVault(rec);
        holdTree(net, rec.id, { tree: r.tree, index: r.index });
        kept.current = null;
        go("vaults");
        return;
      }
      // Nothing on chain, but this browser made the tree itself: a vault that was created here and not opened yet.
      if (sizes === SIZES && knowsTree(r.tree.keyId)) {
        saveVault(rec);
        holdTree(net, rec.id, { tree: r.tree, index: 0 });
        kept.current = null;
        onMade({ id: rec.id, first: rec.first });
        return;
      }
      await wots.close(r.tree.sid);
      kept.current = sizes === SIZES ? { m, b } : null;
      setMiss(sizes === SIZES ? "standard" : "all");
    } finally {
      setStep(null);
    }
  };

  return (
    <div data-restore>
      <p className="max-w-[62ch] text-[13.5px] text-ink-2">Use your backup file or the 24 words. The vault is found on its own, so there is no tree size to pick.</p>
      <div className="mt-5">
        <PhraseSource cta="Find my vault" disabled={step !== null} onPhrase={(m, b) => find(m, b)} />
      </div>
      {step ? (
        <div data-restore-progress className="mt-5">
          <div className="text-[12.5px] text-ink-2">{step.index === 0 ? `Checking the ${2 ** step.h} key tree` : `Following the vault to its current key tree (tree ${step.index + 1})`}</div>
          <div className="mt-2">
            <Bar value={Math.max(0.02, step.progress)} />
          </div>
        </div>
      ) : null}
      {miss ? (
        <div data-restore-miss={miss} className="mt-5 rounded-[4px] border border-coral/40 bg-coral/10 p-4 text-[13px] text-coral-2">
          {miss === "standard" ? (
            <>
              <p>No vault on {NETWORKS[net].name} was opened with this phrase at 16, 64 or 256 keys. Check that the network is the right one.</p>
              <button type="button" className="btn btn-ghost mt-3" onClick={() => kept.current && find(kept.current.m, kept.current.b, RARE_SIZES)}>
                Search the rarer sizes too
              </button>
            </>
          ) : (
            <p>Nothing on {NETWORKS[net].name} at any size up to 1,024 keys. Check the phrase and the network.</p>
          )}
        </div>
      ) : null}
      <button type="button" className="link mt-5 block text-[13px]" onClick={onBack}>
        Create a new vault instead
      </button>
    </div>
  );
}

export function OpenVault() {
  const { net, gen, customVault, customVault2 } = useSettings();
  // New vaults go to the newest contract this app knows on the network.
  const vault = vaultAt(net, gen)!;
  const custom = gen === 2 ? customVault2 : customVault;
  const session = useSession();
  const wallet = session.walletNet === net ? session.wallet : null;
  const vaults = useVaults();
  const [made, setMade] = useState<Made | null>(null);
  const [madeKey, setMadeKey] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [state, setState] = useState<VaultState | null>(null);
  const [terms, setTerms] = useState<VaultState | null>(null);
  const [more, setMore] = useState(false);
  const place = `${net}:${vault}`;
  const mine = made && madeKey === place ? made : null;
  const tokens = tokensAt(net, gen);
  const v1 = vaultAt(net, 1);
  const here = vaults?.filter((v) => v.net === net && (BigInt(v.contract) === BigInt(vault) || (v1 !== null && BigInt(v.contract) === BigInt(v1)))).length ?? 0;

  const refresh = useCallback(async () => {
    if (!mine) return setState(null);
    try {
      setState(await loadVault(net, gen, mine.id));
    } catch {
      // A failed read keeps the last known state on screen.
    }
  }, [net, gen, mine]);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  // The contract-wide fees of Vault v2. They do not depend on a vault, so the empty id is read.
  useEffect(() => {
    setTerms(null);
    if (gen !== 2) return;
    let live = true;
    loadVault(net, 2, "0x0")
      .then((s) => live && setTerms(s))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [net, gen, vault]);

  const funded = Boolean(state?.exists && state.balances.some((b) => b > 0n));
  const current = !wallet ? 1 : funded && !more ? 4 : !mine ? 2 : 3;
  const inVault = tokens
    .map((t, i) => ({ t, b: state?.balances[i] ?? 0n }))
    .filter((x) => x.b > 0n)
    .map((x) => `${formatUnits(x.b, x.t.decimals)} ${x.t.symbol}`)
    .join(", ");

  return (
    <div data-vault-flow data-step={current} className="grid grid-cols-[minmax(0,1fr)] items-start gap-8 lg:grid-cols-[minmax(0,1fr)_320px] lg:gap-10">
      <div>
        <Rail current={current} />
        <div className="mt-8 space-y-4">
          <Panel
            n={1}
            title="Connect wallet"
            state={current === 1 ? "now" : "done"}
            summary={
              wallet ? (
                <span className="flex items-center gap-3">
                  <span data-wallet-address={wallet.address}>
                    {wallet.name} / {shortAddr(wallet.address, 6, 4)}
                  </span>
                  <button type="button" className="link" onClick={() => { rememberWallet(null); signOut(); }}>
                    Disconnect
                  </button>
                </span>
              ) : null
            }
          >
            <p className="mb-5 max-w-[62ch] text-[13.5px] text-ink-2">Your Starknet wallet pays the network fee and funds deposits. It can never withdraw from the vault. Only the vault&apos;s own one-time keys can.</p>
            <WalletPicker net={net} onConnect={(w) => signIn(w, net)} />
          </Panel>

          <Panel n={2} title={restoring ? "Find your vault" : "Create vault"} state={mine ? "done" : current === 2 ? "now" : "next"} summary={mine ? <span data-made-id={mine.id}>Vault {shortAddr(mine.id, 6, 4)}</span> : null}>
            {restoring ? (
              <RestoreVault net={net} gen={gen} vault={vault} onBack={() => setRestoring(false)} onMade={(m) => { setMade(m); setMadeKey(place); setRestoring(false); }} />
            ) : (
              <CreateVault net={net} gen={gen} vault={vault} onRestore={() => setRestoring(true)} onMade={(m) => { setMade(m); setMadeKey(place); }} />
            )}
          </Panel>

          <Panel n={3} title="Deposit" state={current === 3 ? "now" : current === 4 ? "done" : "next"} summary={inVault ? <span>{inVault} in the vault</span> : null}>
            {mine ? <DepositForm net={net} gen={gen} wallet={wallet} vaultId={mine.id} first={mine.first} state={state} onDone={() => { setMore(false); void refresh(); }} /> : null}
          </Panel>

          <Panel n={4} title="Done" state={current === 4 ? "now" : "next"}>
            <div data-funded className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <LiveMark size={16} tone="accent" />
                <span className="text-[14.5px] text-ink">Your vault holds {inVault}.</span>
              </div>
              <div className="flex flex-wrap items-center gap-2.5">
                <button type="button" data-deposit-more className="btn btn-ghost" onClick={() => setMore(true)}>
                  Deposit more
                </button>
                <a href={href("vaults")} className="btn btn-primary">
                  Go to My Vaults <ArrowRight size={14} />
                </a>
              </div>
            </div>
            <p className="mt-4 max-w-[62ch] text-[13px] text-ink-2">Withdrawals are signed with the vault&apos;s one-time keys, from My Vaults. Keep the 24 words and the backup file safe, because they are the only way in.</p>
          </Panel>
        </div>
      </div>

      <aside className="frame frame-plain lg:sticky lg:top-[96px]">
        <dl className="divide-y divide-line text-[13px]">
          <div className="flex items-center justify-between gap-4 px-5 py-4">
            <dt className="label">Network</dt>
            <dd>
              <NetToggle net={net} onChange={setNet} />
            </dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-5 py-4">
            <dt className="label">{gen === 2 ? "Vault v2 contract" : "Vault contract"}</dt>
            <dd>
              <a data-vault-contract={vault} href={contractUrl(net, vault)} target="_blank" rel="noreferrer" className="link mono text-[12px]">
                {shortAddr(vault, 6, 4)}
              </a>
            </dd>
          </div>
          {custom ? (
            <div className="px-5 py-4">
              <dt className="label">{gen === 2 ? "Set in Settings" : "Custom contract"}</dt>
              <dd className="mt-2 text-[12.5px] text-coral-2">{gen === 2 ? "This Vault v2 address was typed into Settings on this browser. Check it against the address Winternitz publishes before you deposit." : "This is not the published Winternitz vault. It was set in Settings on this browser."}</dd>
            </div>
          ) : null}
          <div className="flex items-center justify-between gap-4 px-5 py-4">
            <dt className="label">Signature</dt>
            <dd className="mono text-[12px] text-ink">WOTS+ over Poseidon</dd>
          </div>
          <div className="px-5 py-4">
            <dt className="label">What the owner can do</dt>
            <dd className="mt-2 text-[12.5px] text-ink-2">
              {gen === 2
                ? "Pause new deposits, set deposit limits, and set the fees below their fixed caps with 7 days of notice before any increase. It cannot move, freeze or redirect what a vault holds, and withdrawals always work."
                : "Pause new deposits and set deposit limits. It cannot move, freeze or redirect what a vault holds, and withdrawals always work."}
            </dd>
          </div>
          {gen === 2 ? (
            <div className="px-5 py-4">
              <dt className="label">Fees, read from the contract</dt>
              <dd className="mt-2 text-[12.5px] text-ink-2">
                <FeeTerms state={terms} />
              </dd>
            </div>
          ) : null}
          {NETWORKS[net].testnet ? (
            <div className="px-5 py-4">
              <dt className="label">Testnet</dt>
              <dd className="mt-2 text-[12.5px] text-ink-2">Use test funds only. Nothing here has real value.</dd>
            </div>
          ) : null}
        </dl>
        {here > 0 ? (
          <a href={href("vaults")} data-my-vaults-link className="row-hover flex items-center justify-between border-t border-line px-5 py-4 text-[13px] text-ink">
            <span>
              {here} {here === 1 ? "vault" : "vaults"} in this browser
            </span>
            <span className="mono flex items-center gap-2 text-[11px] uppercase tracking-[0.08em] text-ink-2">
              My Vaults <ArrowRight size={13} />
            </span>
          </a>
        ) : null}
      </aside>
    </div>
  );
}
