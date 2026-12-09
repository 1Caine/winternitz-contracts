// The password-encrypted backup of a recovery phrase. Everything here is symmetric (PBKDF2 with
// SHA-256, then AES-256-GCM), so the file itself has no curve for a quantum computer to solve.
// The phrase is sealed and opened in this page only. It is never sent anywhere.

export type Backup = {
  kind: "winternitz-vault-backup";
  v: 1;
  kdf: "PBKDF2-SHA256";
  iterations: number;
  cipher: "AES-256-GCM";
  salt: string;
  iv: string;
  data: string;
  /** Plain labels so the owner can tell files apart. They are not secret and not trusted on restore. */
  network: string;
  vaultId: string | null;
  created: string;
};

const ITERATIONS = 600_000;
const AAD = new TextEncoder().encode("winternitz-vault-backup:v1");
export const MIN_PASSWORD = 10;

const b64 = (b: ArrayBuffer | Uint8Array) => {
  const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (const x of u) s += String.fromCharCode(x);
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function keyFrom(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function sealPhrase(phrase: string, password: string, meta: { network: string; vaultId: string | null }): Promise<Backup> {
  if (password.length < MIN_PASSWORD) throw new Error(`Use a password of at least ${MIN_PASSWORD} characters.`);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await keyFrom(password, salt, ITERATIONS);
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: AAD as BufferSource }, key, new TextEncoder().encode(phrase));
  return { kind: "winternitz-vault-backup", v: 1, kdf: "PBKDF2-SHA256", iterations: ITERATIONS, cipher: "AES-256-GCM", salt: b64(salt), iv: b64(iv), data: b64(data), network: meta.network, vaultId: meta.vaultId, created: new Date().toISOString() };
}

/** Returns the recovery phrase, or throws when the password is wrong or the file was altered. */
export async function openBackup(backup: Backup, password: string): Promise<string> {
  try {
    const key = await keyFrom(password, unb64(backup.salt), backup.iterations);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(backup.iv) as BufferSource, additionalData: AAD as BufferSource }, key, unb64(backup.data) as BufferSource);
    return new TextDecoder().decode(plain);
  } catch {
    throw new Error("That password does not open this backup.");
  }
}

export function parseBackup(text: string): Backup {
  let b: Partial<Backup>;
  try {
    b = JSON.parse(text) as Partial<Backup>;
  } catch {
    throw new Error("That file is not a Winternitz backup.");
  }
  // The hosted site can also make a backup that a passkey opens. That passkey is bound to the site's
  // own address, so no other address can ask for it, this app included.
  const any = b as { kind?: string; v?: number; kdf?: string };
  if (any.kind === "winternitz-vault-backup" && (any.v === 2 || String(any.kdf ?? "").startsWith("WebAuthn")))
    throw new Error("This backup is opened by a passkey that only works on the site that made it. Use your password backup file or the 24 words here.");
  const ok =
    b.kind === "winternitz-vault-backup" && b.v === 1 && b.kdf === "PBKDF2-SHA256" && b.cipher === "AES-256-GCM" &&
    typeof b.salt === "string" && typeof b.iv === "string" && typeof b.data === "string" &&
    // A file that asks for very few rounds would make a weak key, and one that asks for billions would hang the tab.
    typeof b.iterations === "number" && b.iterations >= 100_000 && b.iterations <= 5_000_000;
  if (!ok) throw new Error("That file is not a Winternitz backup.");
  return b as Backup;
}

export function backupFileName(b: Backup): string {
  const tag = b.vaultId ? BigInt(b.vaultId).toString(16).padStart(8, "0").slice(0, 8) : "new";
  return `winternitz-vault-${tag}-${b.created.slice(0, 10)}.json`;
}

export function downloadBackup(b: Backup): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(b, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = backupFileName(b);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
