import { useEffect, useRef, useState } from "react";
import { NETWORKS, SOURCE_URL } from "@/config";
import { href, useRoute, type Route } from "@/lib/route";
import { useSettings } from "@/lib/settings";
import { shortAddr } from "@/lib/units";
import { signIn, signOut, useSession } from "@/lib/vault/session";
import { connectWallet, findWallets } from "@/lib/wallet";
import { MyVaults } from "@/pages/MyVaults";
import { OpenVault } from "@/pages/OpenVault";
import { Settings } from "@/pages/Settings";
import { Lockup } from "@/ui/Mark";
import { lastWallet, rememberWallet } from "@/ui/WalletPicker";

const PAGES: { route: Route; label: string; title: string; lead: string }[] = [
  { route: "vaults", label: "My Vaults", title: "My Vaults", lead: "Deposit, withdraw and rotate keys. Every signature is made in this browser." },
  { route: "open", label: "Open a Vault", title: "Open a Vault", lead: "A vault is a balance on Starknet that only your 24 words can move, with signatures a quantum computer cannot forge." },
  { route: "settings", label: "Settings", title: "Settings", lead: "Where this app reads from and what it runs. Everything on this page stays in this browser." },
];

const hostOf = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

export function App() {
  const route = useRoute();
  const { net, rpcs } = useSettings();
  const session = useSession();
  const wallet = session.walletNet === net ? session.wallet : null;
  const page = PAGES.find((p) => p.route === route)!;
  const [scrolled, setScrolled] = useState(false);
  const top = useRef<HTMLDivElement>(null);

  // The header turns solid once the page has left the top. A marker element is watched, so nothing runs on scroll.
  useEffect(() => {
    if (!top.current) return;
    const io = new IntersectionObserver(([e]) => setScrolled(!e.isIntersecting));
    io.observe(top.current);
    return () => io.disconnect();
  }, []);

  // A wallet that was connected last time and still trusts this page comes back without a prompt.
  useEffect(() => {
    if (wallet) return;
    const key = lastWallet();
    if (!key) return;
    let live = true;
    const timer = setTimeout(async () => {
      if (!findWallets().some((w) => w.key === key)) return;
      try {
        const w = (window as unknown as Record<string, { request: (c: { type: string; params?: unknown }) => Promise<unknown> }>)[key];
        const accounts = (await w.request({ type: "wallet_requestAccounts", params: { silent_mode: true } })) as string[];
        if (!live || !accounts?.length) return;
        signIn(await connectWallet(key, net), net);
      } catch {
        // The wallet is locked or no longer trusts this page. The person connects again when they want to.
      }
    }, 600);
    return () => {
      live = false;
      clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [net]);

  return (
    <div className="relative min-h-[100dvh] pb-[calc(54px+env(safe-area-inset-bottom,0px))] md:pb-0">
      <div aria-hidden className="glow" />
      <div ref={top} aria-hidden className="absolute top-0 h-2 w-full" />
      <header className="topbar" data-scrolled={scrolled}>
        <div className="wrap flex h-[64px] items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <a href={href("vaults")} aria-label="Winternitz, My Vaults" className="shrink-0">
              <Lockup height={22} />
            </a>
            <span className="pin pin-dark hidden border border-line-2 xs:inline-flex">Self-hosted</span>
          </div>
          <nav aria-label="Pages" className="hidden items-center gap-7 md:flex">
            {PAGES.map((p) => (
              <a key={p.route} href={href(p.route)} className="navlink" aria-current={route === p.route ? "page" : undefined}>
                {p.label}
              </a>
            ))}
          </nav>
          <div className="flex shrink-0 items-center gap-2.5">
            <span data-net-tag={net} className="pin">{NETWORKS[net].label}</span>
            {wallet ? (
              <button type="button" data-wallet-chip={wallet.address} title="Disconnect" className="btn btn-ghost h-9 px-3.5 text-[12.5px]" onClick={() => { rememberWallet(null); signOut(); }}>
                <span className="mono">{shortAddr(wallet.address, 6, 4)}</span>
              </button>
            ) : (
              <a href={href("open")} data-connect className="btn btn-ghost h-9 px-3.5 text-[12.5px]">
                Connect wallet
              </a>
            )}
          </div>
        </div>
      </header>

      <main className="wrap relative pb-16 pt-6 md:pt-10">
        <p data-build-note className="max-w-[78ch] text-[12.5px] leading-[1.6] text-ink-3">
          Self-hosted, open-source build. This page talks only to your wallet and to the Starknet node you chose, <span data-node-host className="mono text-ink-2">{hostOf(rpcs[0])}</span> right now.{" "}
          <a href={SOURCE_URL} target="_blank" rel="noreferrer" className="link">
            Source
          </a>
        </p>
        <div key={route} className="rise">
          <h1 className="mt-7 text-[34px] leading-[1.05] tracking-[-0.025em] md:mt-9 md:text-[46px]">{page.title}</h1>
          <p className="mt-3 max-w-[60ch] text-[14.5px] text-ink-2">{page.lead}</p>
          <div className="mt-8 md:mt-10">{route === "open" ? <OpenVault /> : route === "settings" ? <Settings /> : <MyVaults />}</div>
        </div>
      </main>

      <nav aria-label="Pages" className="tabbar md:hidden">
        {PAGES.map((p) => (
          <a key={p.route} href={href(p.route)} aria-current={route === p.route ? "page" : undefined}>
            {p.label}
          </a>
        ))}
      </nav>
    </div>
  );
}
