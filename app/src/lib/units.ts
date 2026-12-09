// Small pieces of encoding shared by every screen.

export const hex = (v: bigint | number | string) => "0x" + BigInt(v).toString(16);
export const u256 = (v: bigint): [string, string] => [hex(v & ((1n << 128n) - 1n)), hex(v >> 128n)];
export const fromU256 = (low: string, high: string) => BigInt(low) + (BigInt(high) << 128n);

/** "1.5" with 18 decimals becomes 1500000000000000000n. Returns null for anything that is not a plain positive number. */
export function parseUnits(text: string, decimals: number): bigint | null {
  const t = text.trim();
  if (!/^\d+(\.\d+)?$/.test(t)) return null;
  const [whole, frac = ""] = t.split(".");
  if (frac.length > decimals) return null;
  const v = BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
  return v > 0n ? v : null;
}

export function formatUnits(v: bigint, decimals: number, places = 6): string {
  const base = 10n ** BigInt(decimals);
  const whole = v / base;
  const frac = (v % base).toString().padStart(decimals, "0").slice(0, places).replace(/0+$/, "");
  return frac ? `${whole.toLocaleString("en-US")}.${frac}` : whole.toLocaleString("en-US");
}

export function shortAddr(a: string, head = 6, tail = 4): string {
  return a.length <= head + tail + 1 ? a : `${a.slice(0, head)}...${a.slice(-tail)}`;
}

export const isAddress = (a: string) => /^0x[0-9a-fA-F]{1,64}$/.test(a) && BigInt(a) > 0n && BigInt(a) < 1n << 251n;

// A cap is a 128 bit number. The owner sets a token to the largest value to lift its limit, and the
// app prints "No limit" for it instead of the number.
export const NO_LIMIT = (1n << 128n) - 1n;
export const NO_LIMIT_TEXT = "No limit";
export const isNoLimit = (v: bigint) => v >= NO_LIMIT;
