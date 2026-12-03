import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement> & { size?: number };

function baseProps(size: number, props: SVGProps<SVGSVGElement>) {
  return {
    width: size,
    height: size,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
    ...props,
  };
}

/** Precision geometric Cardo cardinal-axis mark. */
export function CardoMark({ size = 16, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <circle cx="8" cy="8" r="5.5" />
      <path d="M8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3" />
      <circle cx="8" cy="8" r="1.4" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function ArrowUpRightIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M4.5 11.5L11.5 4.5" />
      <path d="M6 4.5h5.5V10" />
    </svg>
  );
}

export function RefreshIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M13 8a5 5 0 1 1-1.35-3.42" />
      <path d="M13 2.5v2.75h-2.75" />
    </svg>
  );
}

export function SunIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <circle cx="8" cy="8" r="2.75" />
      <path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.05 1.05M11.55 11.55l1.05 1.05M12.6 3.4l-1.05 1.05M4.45 11.55L3.4 12.6" />
    </svg>
  );
}

export function MoonIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M13 9.75A5.5 5.5 0 0 1 6.25 3a5.5 5.5 0 1 0 6.75 6.75Z" />
    </svg>
  );
}

export function CopyIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
      <path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" />
    </svg>
  );
}

export function CheckIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M3.25 8.25L6.5 11.5l6.25-6.75" />
    </svg>
  );
}

export function CloseIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M4 4l8 8M12 4l-8 8" />
    </svg>
  );
}

export function LockIcon({ size = 13, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <rect x="3.25" y="7.25" width="9.5" height="6.25" rx="1.5" />
      <path d="M5.5 7.25V5.25a2.5 2.5 0 0 1 5 0v2" />
    </svg>
  );
}

export function DownloadIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M8 2.5v8" />
      <path d="M4.75 7.75L8 11l3.25-3.25" />
      <path d="M2.5 13h11" />
    </svg>
  );
}

export function UndoIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M3.25 6.5h6.25a3.5 3.5 0 1 1 0 7H6.5" />
      <path d="M5.75 4L3.25 6.5 5.75 9" />
    </svg>
  );
}

export function DiffIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M8 3.25v4.5M5.75 5.5h4.5M5.75 11.75h4.5" />
    </svg>
  );
}

export function SearchIcon({ size = 14, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <circle cx="7.25" cy="7.25" r="4.5" />
      <path d="M10.75 10.75L13.5 13.5" />
    </svg>
  );
}

export function PauseIcon({ size = 13, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M5.5 3.5v9M10.5 3.5v9" />
    </svg>
  );
}

export function PlayIcon({ size = 13, ...props }: IconProps) {
  return (
    <svg {...baseProps(size, props)}>
      <path d="M5 3.25l7 4.75-7 4.75V3.25Z" />
    </svg>
  );
}
