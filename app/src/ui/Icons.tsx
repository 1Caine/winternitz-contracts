// Five icons from Phosphor Icons (https://phosphoricons.com), MIT licence, copyright 2020 Phosphor
// Icons. Only the paths in use are kept here, so the icon package is not a dependency.
type Props = { size?: number; weight?: "light" | "bold"; className?: string };

const icon = (light: string, bold?: string) =>
  function Icon({ size = 16, weight = "light", className }: Props) {
    return (
      <svg aria-hidden xmlns="http://www.w3.org/2000/svg" width={size} height={size} viewBox="0 0 256 256" fill="currentColor" className={className}>
        <path d={weight === "bold" && bold ? bold : light} />
      </svg>
    );
  };

export const ArrowRight = icon("M220.24,132.24l-72,72a6,6,0,0,1-8.48-8.48L201.51,134H40a6,6,0,0,1,0-12H201.51L139.76,60.24a6,6,0,0,1,8.48-8.48l72,72A6,6,0,0,1,220.24,132.24Z");
export const ArrowUpRight = icon("M198,64V168a6,6,0,0,1-12,0V78.48L68.24,196.24a6,6,0,0,1-8.48-8.48L177.52,70H88a6,6,0,0,1,0-12H192A6,6,0,0,1,198,64Z");
export const Check = icon(
  "M228.24,76.24l-128,128a6,6,0,0,1-8.48,0l-56-56a6,6,0,0,1,8.48-8.48L96,191.51,219.76,67.76a6,6,0,0,1,8.48,8.48Z",
  "M232.49,80.49l-128,128a12,12,0,0,1-17,0l-56-56a12,12,0,1,1,17-17L96,183,215.51,63.51a12,12,0,0,1,17,17Z",
);
export const Copy = icon("M216,34H88a6,6,0,0,0-6,6V82H40a6,6,0,0,0-6,6V216a6,6,0,0,0,6,6H168a6,6,0,0,0,6-6V174h42a6,6,0,0,0,6-6V40A6,6,0,0,0,216,34ZM162,210H46V94H162Zm48-48H174V88a6,6,0,0,0-6-6H94V46H210Z");
