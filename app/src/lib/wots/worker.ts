/// <reference lib="webworker" />
// Key generation and signing run here, off the main thread. Secret seeds stay inside this worker:
// the page only ever receives public values and finished signatures.
import init, * as wots from "@/signer/wots.js";
import { assertTreeFor, type Gen } from "../vault/gen";

type Session = { account: number; skSeed: string; pubSeed: string; ecPriv: string; h: number; nodes: Uint8Array; root: string; keyId: string };
const sessions = new Map<string, Session>();
// The page sends the address of the WebAssembly file first. Every other message waits for it.
let wasmUrl: (url: string) => void;
const wasmAt = new Promise<string>((resolve) => (wasmUrl = resolve));
let ready: Promise<unknown> | null = null;
const boot = () => (ready ??= wasmAt.then((url) => init({ module_or_path: url })));

type Req = { id: number; op: string; args: Record<string, unknown> };

async function run(op: string, a: Record<string, unknown>, id: number): Promise<unknown> {
  await boot();
  switch (op) {
    case "mnemonic":
      return wots.generate_mnemonic();
    case "validate":
      return wots.validate_mnemonic(a.mnemonic as string);
    case "open": {
      // Derives the seeds for (account, tree) and builds the whole key tree.
      const keys = wots.derive_keys(a.mnemonic as string, a.account as number, a.tree as number);
      const h = a.h as number;
      const tree = wots.keygen(keys.sk_seed, keys.pub_seed, h, (done: number, total: number) => postMessage({ id, progress: done / total }));
      const sid = `${tree.key_id}`;
      sessions.set(sid, { account: a.account as number, skSeed: keys.sk_seed, pubSeed: keys.pub_seed, ecPriv: keys.ec_priv, h, nodes: tree.nodes, root: tree.root, keyId: tree.key_id });
      return { sid, account: a.account as number, pubSeed: keys.pub_seed, root: tree.root, keyId: tree.key_id, h };
    }
    case "sign": {
      const s = sessions.get(a.sid as string);
      if (!s) throw new Error("This key tree is no longer loaded. Enter the seed phrase again.");
      // Every signature names the contract generation it is for. The tree's own key path, as this
      // worker derived it, must be that generation's: a v1 tree never signs a v2 message, or the reverse.
      assertTreeFor(a.gen as Gen, { account: s.account });
      const sig = wots.sign(s.skSeed, s.pubSeed, s.h, s.nodes, a.leaf as number, a.msgHash as string);
      if (!wots.verify(s.pubSeed, s.root, s.h, a.msgHash as string, sig)) throw new Error("The signature did not verify locally.");
      return sig;
    }
    case "close":
      sessions.delete(a.sid as string);
      return true;
    case "withdrawHash":
      return wots.vault_withdraw_hash(a.chainId as string, a.vault as string, a.vaultId as string, a.token as string, a.recipient as string, a.amount as string, a.nonce as string, a.expiry as string);
    case "rotateHash":
      return wots.vault_rotate_hash(a.chainId as string, a.vault as string, a.vaultId as string, a.newPubSeed as string, a.newRoot as string, a.newH as number, a.nonce as string, a.expiry as string);
    case "withdrawHashV3":
      return wots.vault_withdraw_hash_v3(a.chainId as string, a.vault as string, a.vaultId as string, a.token as string, a.recipient as string, a.amount as string, a.minReceived as string, a.nonce as string, a.expiry as string);
    case "rotateHashV3":
      return wots.vault_rotate_hash_v3(a.chainId as string, a.vault as string, a.vaultId as string, a.newPubSeed as string, a.newRoot as string, a.newH as number, a.nonce as string, a.expiry as string);
    default:
      throw new Error(`Unknown operation ${op}`);
  }
}

self.onmessage = async (e: MessageEvent<Req | { boot: string }>) => {
  if ("boot" in e.data) return wasmUrl(e.data.boot);
  const { id, op, args } = e.data;
  try {
    postMessage({ id, result: await run(op, args, id) });
  } catch (err) {
    postMessage({ id, error: String((err as Error)?.message ?? err) });
  }
};
