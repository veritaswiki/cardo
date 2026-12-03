import type { ReactNode } from "react";

export type Tone = "ok" | "warn" | "crit" | "accent" | "muted";

export function StatusDot({
  tone,
  label,
}: {
  tone: "ok" | "warn" | "crit" | "muted";
  label?: string;
}) {
  return (
    <span
      className={`dot dot-${tone}`}
      role={label ? "img" : undefined}
      aria-label={label}
      title={label}
    />
  );
}

export function Badge({
  tone = "muted",
  mono = false,
  className = "",
  children,
}: {
  tone?: Tone;
  mono?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const classes = [
    "badge",
    `badge-${tone}`,
    mono ? "badge-mono" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");
  return <span className={classes}>{children}</span>;
}

export function InlineBanner({
  tone,
  role,
  onRetry,
  onDismiss,
  children,
}: {
  tone: "crit" | "ok" | "warn";
  role?: "alert" | "status";
  onRetry?: () => void;
  onDismiss?: () => void;
  children: ReactNode;
}) {
  return (
    <div
      className={`inline-banner inline-banner-${tone}`}
      role={role ?? (tone === "crit" ? "alert" : "status")}
    >
      {children}
      {onRetry ? (
        <button type="button" className="btn btn-sm" onClick={onRetry}>
          Retry
        </button>
      ) : null}
      {onDismiss ? (
        <button type="button" className="btn btn-ghost btn-sm" onClick={onDismiss}>
          Dismiss
        </button>
      ) : null}
    </div>
  );
}

export function InlineErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <InlineBanner tone="crit" role="alert" onRetry={onRetry}>
      <span>{message}</span>
    </InlineBanner>
  );
}

export function EmptyState({ text }: { text: string }) {
  return <div className="empty-state">{text}</div>;
}
