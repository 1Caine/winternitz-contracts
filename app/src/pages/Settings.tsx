import { useEffect, useState } from "react";
import { NETWORKS, SOURCE_URL, type NetId } from "@/config";
import { contractUrl, probe, read } from "@/lib/rpc";
import { isRpcUrl, setNet, setRpcs, setVault, useSettings } from "@/lib/settings";
import { isAddress } from "@/lib/units";
import { SIGNER_WASM_SHA256 } from "@/signer/hash";
import { ArrowUpRight } from "@/ui/Icons";
import { LiveMark } from "@/ui/Mark";
import { NetToggle, Spinner, field } from "@/ui/parts";

type NodeState = { url: string; state: "reading" } | { url: string; state: "ok"; block: number } | { url: string; state: "wrong" | "down"; why: string };

const host = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

async function probeAll(net: NetId, urls: string[], onState: (s: NodeState[]) => void): Promise<NodeState[]> {
  const states: NodeState[] = urls.map((url) => ({ url, state: "reading" }));
  onState([...states]);
  await Promise.all(
    urls.map(async (url, i) => {
      try {
        const p = await probe(url);
        states[i] = BigInt(p.chainId) === BigInt(NETWORKS[net].chainId) ? { url, state: "ok", block: p.block } : { url, state: "wrong", why: `This node serves another network, not ${NETWORKS[net].name}.` };
      } catch {
        states[i] = { url, state: "down", why: "No answer. The node may be down, or it may not accept requests from a browser." };
      }
      onState([...states]);
    }),
  );
  return states;
}

function Nodes() {
  const { net, rpcs, customRpcs } = useSettings();
  const [text, setText] = useState(rpcs.join("\n"));
  const [nodes, setNodes] = useState<NodeState[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const listed = rpcs.join("\n");

  useEffect(() => {
    setText(listed);
    setError(null);
    void probeAll(net, listed.split("\n"), setNodes);
  }, [net, listed]);

  const save = async () => {
    setError(null);
    setSaved(false);
    const urls = [...new Set(text.split(/\s+/).map((u) => u.trim()).filter(Boolean))];
    if (!urls.length) return setError("Enter at least one node address, or go back to the defaults.");
    const bad = urls.find((u) => !isRpcUrl(u));
    if (bad) return setError(`"${bad.slice(0, 80)}" is not a node address. Use an https address, or http://localhost for a node on this machine.`);
    setSaving(true);
    try {
      // A node of the wrong network would show a vault as missing, so the list is checked before it is kept.
      const states = await probeAll(net, urls, setNodes);
      const wrong = states.find((s) => s.state === "wrong");
      if (wrong) return setError(`${host(wrong.url)} serves another network. Nothing was saved.`);
      if (!states.some((s) => s.state === "ok")) return setError("None of these nodes answered. Nothing was saved.");
      setRpcs(net, urls);
      setSaved(true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <section data-settings="nodes" className="frame px-5 py-5 md:px-6 md:py-6">
      <h2 className="text-[19px]">Starknet nodes</h2>
      <p className="mt-2 max-w-[66ch] text-[13.5px] text-ink-2">Balances, key counts and transaction results are read from these nodes, in this order. Any public Starknet JSON-RPC address works, and so does your own node. One address per line.</p>
      <ul data-node-list className="mt-5 divide-y divide-line border-y border-line">
        {nodes.map((n) => (
          <li key={n.url} data-node={n.url} data-node-state={n.state} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-3">
            <span className="flex min-w-0 items-center gap-3">
              {n.state === "reading" ? <Spinner /> : <LiveMark size={13} tone={n.state === "ok" ? "accent" : "coral"} label={n.state === "ok" ? "Answering" : "Not usable"} />}
              <span className="mono min-w-0 truncate text-[12.5px] text-ink">{host(n.url)}</span>
            </span>
            <span className={`mono text-[11.5px] ${n.state === "ok" || n.state === "reading" ? "text-ink-2" : "text-coral-2"}`}>{n.state === "ok" ? `block ${n.block.toLocaleString("en-US")}` : n.state === "reading" ? "asking" : n.why}</span>
          </li>
        ))}
      </ul>
      <label className="label mt-6 block" htmlFor="rpc-list">
        Node addresses for {NETWORKS[net].name}
      </label>
      <textarea
        id="rpc-list"
        data-bare
        data-rpc-input
        rows={Math.max(3, text.split("\n").length)}
        spellCheck={false}
        autoCapitalize="none"
        autoCorrect="off"
        className="mono mt-2 w-full resize-y rounded-xl border border-line bg-bg/60 p-3.5 text-[16px] leading-[1.6] text-ink outline-none placeholder:text-ink-3 focus:border-accent/60 md:text-[13px]"
        value={text}
        onChange={(e) => { setText(e.target.value); setSaved(false); }}
      />
      {error ? (
        <p role="alert" className="mt-3 text-[13px] text-coral-2">
          {error}
        </p>
      ) : null}
      <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-3">
        <button type="button" data-rpc-save className="btn btn-primary" disabled={saving || text.trim() === listed} onClick={save}>
          {saving ? <Spinner dark /> : null}
          Check and save
        </button>
        {customRpcs ? (
          <button type="button" data-rpc-reset className="link text-[13px]" onClick={() => { setRpcs(net, null); setSaved(false); }}>
            Go back to the default nodes
          </button>
        ) : null}
        {saved ? <span data-rpc-saved className="mono text-[12px] text-accent-2">Saved in this browser</span> : null}
      </div>
    </section>
  );
}

function VaultContract() {
  const { net, vault, customVault } = useSettings();
  const [text, setText] = useState(customVault ? vault : "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setText(customVault ? vault : "");
    setError(null);
  }, [net, vault, customVault]);

  const save = async () => {
    setError(null);
    const a = text.trim();
    if (!isAddress(a)) return setError("Enter a Starknet contract address, starting with 0x.");
    setBusy(true);
    try {
      // The address must answer like a vault before it replaces the published one.
      await read(net, a, "is_paused");
      await read(net, a, "get_token_info", [NETWORKS[net].tokens[0].address]);
      setVault(net, a);
    } catch {
      setError(`No vault contract answered at that address on ${NETWORKS[net].name}. Nothing was changed.`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section data-settings="vault" className="frame px-5 py-5 md:px-6 md:py-6">
      <h2 className="text-[19px]">Vault contract</h2>
      <p className="mt-2 max-w-[66ch] text-[13.5px] text-ink-2">
        The app uses the published Winternitz vault on {NETWORKS[net].name}. Change this only if you deployed your own copy of the contract. Vaults are listed per contract, so yours stay apart from the published one.
      </p>
      <dl className="mt-5 grid gap-x-6 gap-y-3 text-[13px] sm:grid-cols-[150px_minmax(0,1fr)]">
        <dt className="label pt-1">In use</dt>
        <dd className="min-w-0">
          <a data-vault-in-use={vault} href={contractUrl(net, vault)} target="_blank" rel="noreferrer" className="link mono break-all text-[12.5px]">
            {vault}
          </a>
          <span className={`ml-3 ${customVault ? "pin pin-dark border border-coral/60" : "pin"}`}>{customVault ? "Custom" : "Published"}</span>
        </dd>
      </dl>
      <details className="mt-5 border-t border-line pt-4" open={customVault}>
        <summary className="mono cursor-pointer text-[11px] uppercase tracking-[0.08em] text-ink-3">Advanced: use another contract</summary>
        <label className="label mt-4 block" htmlFor="vault-address">
          Contract address
        </label>
        <input id="vault-address" data-bare data-vault-input placeholder="0x" autoCapitalize="none" autoCorrect="off" spellCheck={false} className={`${field} mono mt-2 md:text-[13px]`} value={text} onChange={(e) => setText(e.target.value)} />
        {error ? (
          <p role="alert" className="mt-3 text-[13px] text-coral-2">
            {error}
          </p>
        ) : null}
        <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-3">
          <button type="button" data-vault-save className="btn btn-ghost" disabled={busy || !text.trim()} onClick={save}>
            {busy ? <Spinner /> : null}
            Check and use this contract
          </button>
          {customVault ? (
            <button type="button" data-vault-reset className="link text-[13px]" onClick={() => setVault(net, null)}>
              Go back to the published contract
            </button>
          ) : null}
        </div>
      </details>
    </section>
  );
}

/** Hashes the WebAssembly signer this page is serving and compares it with the published hash. */
function Signer() {
  const [got, setGot] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        if (!crypto?.subtle) throw new Error("This page is not on https or localhost, so the browser cannot hash the file here. Compare it with sha256sum instead.");
        const bytes = await (await fetch(new URL("signer/wots_bg.wasm", document.baseURI), { cache: "no-store" })).arrayBuffer();
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
        if (live) setGot([...digest].map((b) => b.toString(16).padStart(2, "0")).join(""));
      } catch (e) {
        if (live) setError((e as Error).message);
      }
    })();
    return () => {
      live = false;
    };
  }, []);
  const match = got === SIGNER_WASM_SHA256;
  return (
    <section data-settings="signer" data-signer-match={got ? String(match) : "pending"} className="frame px-5 py-5 md:px-6 md:py-6">
      <h2 className="text-[19px]">Signer file</h2>
      <p className="mt-2 max-w-[66ch] text-[13.5px] text-ink-2">Keys are made and signatures are produced by one WebAssembly file, built from the Rust source in the signer folder of the repository. This is the file this page is serving right now.</p>
      <dl className="mt-5 grid gap-x-6 gap-y-3 text-[13px] sm:grid-cols-[150px_minmax(0,1fr)]">
        <dt className="label pt-1">Published SHA-256</dt>
        <dd className="mono break-all text-[12.5px] text-ink">{SIGNER_WASM_SHA256}</dd>
        <dt className="label pt-1">Served here</dt>
        <dd className="mono break-all text-[12.5px] text-ink">{got ?? (error ? "not computed" : "hashing")}</dd>
      </dl>
      <p className={`mt-4 flex items-center gap-3 text-[13px] ${got && !match ? "text-coral-2" : "text-ink-2"}`}>
        {got ? <LiveMark size={14} tone={match ? "accent" : "coral"} /> : null}
        <span>{error ?? (!got ? "Hashing the file" : match ? "The two match. This page serves the published signer." : "The two differ. Do not use this copy with a real phrase.")}</span>
      </p>
    </section>
  );
}

export function Settings() {
  const { net } = useSettings();
  return (
    <div data-settings-page className="grid gap-5">
      <section data-settings="network" className="frame flex flex-wrap items-center justify-between gap-4 px-5 py-5 md:px-6">
        <div>
          <h2 className="text-[19px]">Network</h2>
          <p className="mt-1 max-w-[56ch] text-[13.5px] text-ink-2">{NETWORKS[net].testnet ? "Starknet Sepolia is the testnet. Use test funds only." : "Starknet mainnet. Funds here are real."}</p>
        </div>
        <NetToggle net={net} onChange={setNet} />
      </section>
      <Nodes />
      <VaultContract />
      <Signer />
      <section data-settings="about" className="frame frame-plain px-5 py-5 md:px-6 md:py-6">
        <h2 className="text-[19px]">About this build</h2>
        <p className="mt-2 max-w-[66ch] text-[13.5px] text-ink-2">
          This is the open-source vault app, built to run from plain files with no server behind it. It makes requests to the Starknet nodes listed above and to nothing else, and it talks to the wallet extension in your browser. Your settings and your vault list stay in this browser.
        </p>
        <a href={SOURCE_URL} target="_blank" rel="noreferrer" className="link mt-4 inline-flex items-center gap-1 text-[13.5px]">
          Source code and build instructions <ArrowUpRight size={12} />
        </a>
      </section>
    </div>
  );
}
