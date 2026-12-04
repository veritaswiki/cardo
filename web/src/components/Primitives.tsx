import type { ComponentChildren } from "preact";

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
      class={`dot dot-${tone}`}
      role={label ? "img" : undefined}
      aria-label={label}
      title={label}
    />
  );
}

/** Zero-Pill quiet semantic metadata text (replaces decorative capsule pills). */
export function MetaText({
  tone = "muted",
  mono = false,
  className = "",
  children,
}: {
  tone?: Tone;
  mono?: boolean;
  className?: string;
  children: ComponentChildren;
}) {
  return (
    <span
      class={`meta-text meta-text-${tone}${mono ? " mono" : ""}${className ? ` ${className}` : ""}`}
    >
      {children}
    </span>
  );
}

/** Compact bordered status marker strictly reserved for high-signal policy/HTTP cells. */
export function Badge({
  tone = "muted",
  mono = false,
  className = "",
  children,
}: {
  tone?: Tone;
  mono?: boolean;
  className?: string;
  children: ComponentChildren;
}) {
  return (
    <span
      class={`badge badge-${tone}${mono ? " badge-mono" : ""}${className ? ` ${className}` : ""}`}
    >
      {children}
    </span>
  );
}

export function Kbd({ children }: { children: ComponentChildren }) {
  return <kbd class="kbd">{children}</kbd>;
}

/** 3px precision proportional instrumentation bar using GPU-composited scaleX. */
export function MicroBar({
  ratio,
  tone = "ok",
  label,
}: {
  ratio: number;
  tone?: Tone;
  label?: string;
}) {
  const clamped = Number.isFinite(ratio) ? Math.min(1, Math.max(0, ratio)) : 0;
  return (
    <div
      class="micro-bar-track"
      role={label ? "meter" : undefined}
      aria-label={label}
      aria-valuemin={label ? 0 : undefined}
      aria-valuemax={label ? 100 : undefined}
      aria-valuenow={label ? Math.round(clamped * 100) : undefined}
      aria-hidden={label ? undefined : true}
    >
      <div
        class={`micro-bar-fill micro-bar-${tone}`}
        style={{ transform: `scaleX(${clamped.toFixed(4)})` }}
      />
    </div>
  );
}

export function SectionHeader({
  title,
  count,
  badge,
  actions,
}: {
  title: string;
  count?: ComponentChildren;
  badge?: ComponentChildren;
  actions?: ComponentChildren;
}) {
  return (
    <header class="section-header">
      <div class="section-title-group">
        <h2 class="section-eyebrow">{title}</h2>
        {count !== undefined ? <span class="section-count">{count}</span> : null}
        {badge}
      </div>
      {actions ? <div class="section-actions">{actions}</div> : null}
    </header>
  );
}

export function KvItem({
  label,
  value,
  children,
}: {
  label: string;
  value: ComponentChildren;
  children?: ComponentChildren;
}) {
  return (
    <div class="kv-cell">
      <dt class="kv-label">{label}</dt>
      <dd class="kv-value">{value}</dd>
      {children}
    </div>
  );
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
  children: ComponentChildren;
}) {
  return (
    <div
      class={`inline-banner inline-banner-${tone}`}
      role={role ?? (tone === "crit" ? "alert" : "status")}
    >
      {children}
      {onRetry ? (
        <button type="button" class="btn btn-sm" onClick={onRetry}>
          Retry
        </button>
      ) : null}
      {onDismiss ? (
        <button type="button" class="btn btn-ghost btn-sm" onClick={onDismiss}>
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

export function EmptyState({
  text,
  actionLabel,
  onAction,
}: {
  text: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div class="empty-state">
      <p class="empty-state-text">{text}</p>
      {actionLabel && onAction ? (
        <button type="button" class="btn btn-sm" onClick={onAction}>
          {actionLabel}
        </button>
      ) : null}
    </div>
  );
}

/** Geometry-matched cold-load skeleton avoiding layout jump across all 4 views. */
export function ViewSkeleton({
  variant,
}: {
  variant: "hub" | "network" | "ai-connect" | "logs";
}) {
  if (variant === "logs") {
    return (
      <div class="skeleton-stack" aria-busy="true" aria-label="Loading log stream">
        <div class="skeleton-bar skeleton-bar-lg" />
        <div class="skeleton-bar skeleton-bar-row" />
        <div class="skeleton-bar skeleton-bar-row" />
        <div class="skeleton-bar skeleton-bar-row" />
        <div class="skeleton-bar skeleton-bar-row" />
      </div>
    );
  }
  if (variant === "ai-connect") {
    return (
      <div class="skeleton-stack" aria-busy="true" aria-label="Loading AI Connect">
        <div class="skeleton-bar skeleton-bar-lg" />
        <div class="skeleton-bar skeleton-bar-lg" />
      </div>
    );
  }
  return (
    <div
      class="skeleton-stack"
      aria-busy="true"
      aria-label={variant === "hub" ? "Loading hub state" : "Loading network topology"}
    >
      <div class="skeleton-bar skeleton-bar-strip" />
      <div class="skeleton-grid">
        <div class="skeleton-bar skeleton-bar-card" />
        <div class="skeleton-bar skeleton-bar-card" />
        <div class="skeleton-bar skeleton-bar-card" />
      </div>
    </div>
  );
}
