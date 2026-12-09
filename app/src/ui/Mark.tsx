type Tone = "accent" | "coral" | "quiet";

/** The Winternitz symbol, coloured by the current text colour. */
export function Mark({ size = 20, className = "" }: { size?: number; className?: string }) {
  return <span aria-hidden className={`mark ${className}`} style={{ height: size }} />;
}

/** Status indicator: the symbol with a breathing glow. It stands wherever a status dot would go. */
export function LiveMark({ size = 16, tone = "accent", label }: { size?: number; tone?: Tone; label?: string }) {
  return (
    <span className="live" data-tone={tone === "accent" ? undefined : tone} role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true}>
      <span className="mark" style={{ height: size }} />
    </span>
  );
}

export function Lockup({ height = 26 }: { height?: number }) {
  return (
    <span className="inline-flex items-center" style={{ gap: height * 0.42 }}>
      <Mark size={height} />
      <span aria-hidden className="wordmark" style={{ height: height * 0.8 }} />
      <span className="sr-only">Winternitz</span>
    </span>
  );
}
