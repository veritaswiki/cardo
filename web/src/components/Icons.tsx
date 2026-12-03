import type { ComponentChildren, JSX } from "preact";

type IconProps = JSX.SVGAttributes<SVGSVGElement> & { size?: number };

function Svg({
  size,
  children,
  ...props
}: IconProps & { size: number; children: ComponentChildren }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {children}
    </svg>
  );
}

function pathIcon(d: string, defSize = 14) {
  return function PathIcon({ size = defSize, ...p }: IconProps) {
    return (
      <Svg size={size} {...p}>
        <path d={d} />
      </Svg>
    );
  };
}

/** Precision geometric Cardo cardinal-axis mark. */
export function CardoMark({ size = 16, ...p }: IconProps) {
  return (
    <Svg size={size} {...p}>
      <circle cx="8" cy="8" r="5.5" />
      <path d="M8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3" />
      <circle cx="8" cy="8" r="1.4" fill="currentColor" stroke="none" />
    </Svg>
  );
}

export const ArrowUpRightIcon = pathIcon("M4.5 11.5L11.5 4.5M6 4.5h5.5V10");
export const RefreshIcon = pathIcon("M13 8a5 5 0 1 1-1.35-3.42M13 2.5v2.75h-2.75");
export const MoonIcon = pathIcon("M13 9.75A5.5 5.5 0 0 1 6.25 3a5.5 5.5 0 1 0 6.75 6.75Z");
export const CheckIcon = pathIcon("M3.25 8.25L6.5 11.5l6.25-6.75");
export const CloseIcon = pathIcon("M4 4l8 8M12 4l-8 8");
export const DownloadIcon = pathIcon("M8 2.5v8M4.75 7.75L8 11l3.25-3.25M2.5 13h11");
export const UndoIcon = pathIcon("M3.25 6.5h6.25a3.5 3.5 0 1 1 0 7H6.5M5.75 4L3.25 6.5 5.75 9");
export const DiffIcon = pathIcon("M8 3.25v4.5M5.75 5.5h4.5M5.75 11.75h4.5");
export const PauseIcon = pathIcon("M5.5 3.5v9M10.5 3.5v9", 13);
export const PlayIcon = pathIcon("M5 3.25l7 4.75-7 4.75V3.25Z", 13);

export function SunIcon({ size = 14, ...p }: IconProps) {
  return (
    <Svg size={size} {...p}>
      <circle cx="8" cy="8" r="2.75" />
      <path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.05 1.05M11.55 11.55l1.05 1.05M12.6 3.4l-1.05 1.05M4.45 11.55L3.4 12.6" />
    </Svg>
  );
}

export function CopyIcon({ size = 14, ...p }: IconProps) {
  return (
    <Svg size={size} {...p}>
      <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
      <path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" />
    </Svg>
  );
}

export function LockIcon({ size = 13, ...p }: IconProps) {
  return (
    <Svg size={size} {...p}>
      <rect x="3.25" y="7.25" width="9.5" height="6.25" rx="1.5" />
      <path d="M5.5 7.25V5.25a2.5 2.5 0 0 1 5 0v2" />
    </Svg>
  );
}

export function SearchIcon({ size = 14, ...p }: IconProps) {
  return (
    <Svg size={size} {...p}>
      <circle cx="7.25" cy="7.25" r="4.5" />
      <path d="M10.75 10.75L13.5 13.5" />
    </Svg>
  );
}
