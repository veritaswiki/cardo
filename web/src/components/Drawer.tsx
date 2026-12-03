import {
  useEffect,
  useId,
  useRef,
  type ReactNode,
} from "react";
import { CloseIcon } from "./Icons.tsx";

export interface DrawerProps {
  title: string;
  subtitle?: ReactNode;
  titlePrefix?: ReactNode;
  titleSuffix?: ReactNode;
  width?: "default" | "wide";
  closeLabel?: string;
  onClose: () => void;
  children: ReactNode;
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
  onClose,
  children,
}: DrawerProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLElement | null>(null);
  const scrimPointerDownRef = useRef<boolean>(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const previouslyFocused =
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
      const insidePanel =
        active instanceof Node && panelRef.current.contains(active);

      if (e.shiftKey) {
        if (!insidePanel || active === first || active === panelRef.current) {
          e.preventDefault();
          last?.focus();
        }
      } else if (!insidePanel || active === last) {
        e.preventDefault();
        first?.focus();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
      if (previouslyFocused && previouslyFocused.isConnected) {
        previouslyFocused.focus({ preventScroll: true });
      }
    };
  }, []);

  const hasDecoratedTitle = Boolean(titlePrefix || titleSuffix);
  const panelClass =
    width === "wide" ? "drawer-panel drawer-panel-wide" : "drawer-panel";

  return (
    <div
      className="drawer-scrim"
      role="presentation"
      onPointerDown={(e) => {
        scrimPointerDownRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (scrimPointerDownRef.current && e.target === e.currentTarget) {
          onClose();
        }
        scrimPointerDownRef.current = false;
      }}
    >
      <aside
        ref={panelRef}
        className={panelClass}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
      >
        <div className="drawer-head">
          <div className="cell-stack">
            {hasDecoratedTitle ? (
              <div className="cell-inline">
                {titlePrefix}
                <h3 id={titleId} className="drawer-title">
                  {title}
                </h3>
                {titleSuffix}
              </div>
            ) : (
              <h3 id={titleId} className="drawer-title">
                {title}
              </h3>
            )}
            {subtitle ? <span className="drawer-subtitle">{subtitle}</span> : null}
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label={closeLabel ?? `Close ${title}`}
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  );
}
