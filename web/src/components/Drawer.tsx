import type { ComponentChildren } from "preact";
import { useEffect, useId, useRef } from "preact/hooks";
import { CloseIcon } from "./Icons.tsx";

export interface DrawerProps {
  title: string;
  subtitle?: ComponentChildren;
  titlePrefix?: ComponentChildren;
  titleSuffix?: ComponentChildren;
  width?: "default" | "wide";
  closeLabel?: string;
  entity?: string;
  entityId?: string;
  onClose: () => void;
  children: ComponentChildren;
}

const FOCUSABLE_SELECTOR =
  'a[href], button:not(:disabled), textarea:not(:disabled), input:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])';

export function Drawer({
  title,
  subtitle,
  titlePrefix,
  titleSuffix,
  width = "default",
  closeLabel,
  entity,
  entityId,
  onClose,
  children,
}: DrawerProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLElement | null>(null);
  const scrimDownRef = useRef<boolean>(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const prevFocus =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    panelRef.current?.focus({ preventScroll: true });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (e.isComposing) return;
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key !== "Tab" || !panelRef.current) return;
      const focusables = Array.from(
        panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      );
      if (focusables.length === 0) {
        e.preventDefault();
        panelRef.current.focus({ preventScroll: true });
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      const inside = active instanceof Node && panelRef.current.contains(active);
      if (e.shiftKey) {
        if (!inside || active === first || active === panelRef.current) {
          e.preventDefault();
          last?.focus();
        }
      } else if (!inside || active === last) {
        e.preventDefault();
        first?.focus();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
      if (prevFocus && prevFocus.isConnected) {
        prevFocus.focus({ preventScroll: true });
      }
    };
  }, []);

  const hasDecorated = Boolean(titlePrefix || titleSuffix);
  const heading = (
    <h3 id={titleId} class="drawer-title">
      {title}
    </h3>
  );

  return (
    <div
      class="drawer-scrim"
      role="presentation"
      onPointerDown={(e) => {
        scrimDownRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (scrimDownRef.current && e.target === e.currentTarget) onClose();
        scrimDownRef.current = false;
      }}
    >
      <aside
        ref={panelRef}
        class={width === "wide" ? "drawer-panel drawer-panel-wide" : "drawer-panel"}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        data-cardo-entity={entity}
        data-cardo-id={entityId}
        tabIndex={-1}
      >
        <div class="drawer-head">
          <div class="cell-stack">
            {hasDecorated ? (
              <div class="cell-inline">
                {titlePrefix}
                {heading}
                {titleSuffix}
              </div>
            ) : (
              heading
            )}
            {subtitle ? <span class="drawer-subtitle">{subtitle}</span> : null}
          </div>
          <button
            type="button"
            class="icon-btn"
            onClick={onClose}
            aria-label={closeLabel ?? `Close ${title}`}
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div class="drawer-body">{children}</div>
      </aside>
    </div>
  );
}
