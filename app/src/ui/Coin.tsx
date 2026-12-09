// Token logos, served as small SVG files from this app's own coins folder.
const FILES: Record<string, string> = { STRK: "strk", ETH: "eth", USDC: "usdc" };

/** A logo when the token has one, nothing otherwise. */
export function CoinFor({ of, size = 16 }: { of: string; size?: number }) {
  const file = FILES[of.toUpperCase()];
  return file ? <img src={`./coins/${file}.svg`} alt="" aria-hidden width={size} height={size} decoding="async" className="coin" style={{ width: size, height: size }} /> : null;
}
