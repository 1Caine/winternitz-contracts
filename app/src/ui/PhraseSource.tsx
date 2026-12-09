import { useRef, useState } from "react";
import { openBackup, parseBackup, type Backup } from "@/lib/wots/backup";
import { wots } from "@/lib/wots/client";
import { Spinner, field } from "./parts";

type Mode = "password" | "file" | "phrase";

/**
 * Gets the recovery phrase for one action, from the encrypted copy in this browser, from a backup
 * file, or typed in. The phrase is handed to `onPhrase` and never kept here.
 */
export function PhraseSource({ sealed, onPhrase, cta, disabled }: { sealed?: Backup | null; onPhrase: (mnemonic: string, backup: Backup | null) => Promise<void> | void; cta: string; disabled?: boolean }) {
  const [mode, setMode] = useState<Mode>(sealed ? "password" : "file");
  const [password, setPassword] = useState("");
  const [phrase, setPhrase] = useState("");
  const [file, setFile] = useState<Backup | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [working, setWorking] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  const modes: [Mode, string][] = [...(sealed ? ([["password", "Password"]] as [Mode, string][]) : []), ["file", "Backup file"], ["phrase", "Recovery phrase"]];

  const run = async () => {
    setError(null);
    setWorking(true);
    try {
      if (mode === "phrase") {
        const m = phrase.trim().split(/\s+/).filter(Boolean).join(" ").toLowerCase();
        if (!(await wots.validate(m))) throw new Error("That is not a valid 24 word phrase. Check the spelling and the order.");
        await onPhrase(m, null);
        setPhrase("");
      } else {
        const b = mode === "password" ? sealed : file;
        if (!b) throw new Error("Choose your backup file first.");
        const m = await openBackup(b, password);
        await onPhrase(m, b);
        setPassword("");
      }
    } catch (e) {
      setError((e as Error).message || "That did not work.");
    } finally {
      setWorking(false);
    }
  };

  const ready = mode === "phrase" ? phrase.trim().split(/\s+/).length >= 12 : password.length > 0 && (mode === "password" || file !== null);

  return (
    <form
      data-phrase-source
      onSubmit={(e) => {
        e.preventDefault();
        if (ready && !working && !disabled) void run();
      }}
    >
      <div className="inline-flex rounded-full border border-line-2 p-0.5">
        {modes.map(([m, label]) => (
          <button key={m} type="button" data-phrase-mode={m} aria-pressed={mode === m} onClick={() => { setMode(m); setError(null); }} className={`mono h-7 rounded-full px-3 text-[10px] uppercase tracking-[0.08em] transition-colors duration-150 ${mode === m ? "bg-ink text-bg" : "text-ink-2"}`}>
            {label}
          </button>
        ))}
      </div>
      <div className="mt-4 grid gap-3">
        {mode === "file" ? (
          <div className="flex flex-wrap items-center gap-3">
            <input
              ref={picker}
              type="file"
              accept="application/json,.json"
              className="sr-only"
              aria-label="Backup file"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                try {
                  setFile(parseBackup(await f.text()));
                  setFileName(f.name);
                  setError(null);
                } catch (err) {
                  setFile(null);
                  setFileName(null);
                  setError((err as Error).message);
                }
              }}
            />
            <button type="button" className="btn btn-ghost" onClick={() => picker.current?.click()}>
              {file ? "Choose another file" : "Choose backup file"}
            </button>
            {fileName ? <span className="mono min-w-0 truncate text-[12px] text-ink-2">{fileName}</span> : null}
          </div>
        ) : null}
        {mode === "phrase" ? (
          <textarea
            data-bare
            rows={3}
            aria-label="Recovery phrase"
            placeholder="24 words, in order"
            className="mono w-full resize-none rounded-xl border border-line bg-bg/60 p-3.5 text-[16px] leading-[1.5] text-ink outline-none placeholder:text-ink-3 focus:border-accent/60"
            autoCapitalize="none"
            autoCorrect="off"
            autoComplete="off"
            spellCheck={false}
            value={phrase}
            onChange={(e) => setPhrase(e.target.value)}
          />
        ) : (
          <input data-bare type="password" aria-label="Backup password" placeholder="Backup password" autoComplete="current-password" className={field} value={password} onChange={(e) => setPassword(e.target.value)} />
        )}
      </div>
      {error ? (
        <p role="alert" className="mt-3 text-[13px] text-coral-2">
          {error}
        </p>
      ) : null}
      <button type="submit" className="btn btn-primary mt-4" disabled={!ready || working || disabled}>
        {working ? <Spinner dark /> : null}
        {cta}
      </button>
      <p className="mt-3 text-[12px] text-ink-3">It is used in this page only and is never sent anywhere.</p>
    </form>
  );
}
