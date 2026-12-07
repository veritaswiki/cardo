import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ArrowUpRightIcon, CloseIcon, SearchIcon } from "./Icons.tsx";
import { Kbd, MetaText, StatusDot } from "./Primitives.tsx";

export type PaletteGroup =
  | "Navigate"
  | "Services"
  | "Nodes"
  | "AI Connect"
  | "Actions";

export interface PaletteItem {
  id: string;
  group: PaletteGroup;
  label: string;
  subtitle?: string;
  keywords?: string;
  shortcut?: string;
  badge?: string;
  badgeTone?: "ok" | "warn" | "crit" | "accent" | "muted";
  dotTone?: "ok" | "warn" | "crit" | "muted";
  external?: boolean;
  disabled?: boolean;
  entity?: string;
  entityId?: string;
  onSelect: () => void;
}

const FOCUSABLE_SELECTOR =
  'a[href], button:not(:disabled), textarea:not(:disabled), input:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])';

const PALETTE_LISTBOX_ID = "cardo-palette-listbox";

export function stepActivePaletteIndex(
  items: readonly PaletteItem[],
  currentIdx: number,
  delta: 1 | -1,
): number {
  const n = items.length;
  if (n === 0) return -1;
  const start =
    currentIdx >= 0 && currentIdx < n ? currentIdx : delta === 1 ? n - 1 : 0;
  for (let step = 1; step <= n; step += 1) {
    const candidate = (((start + delta * step) % n) + n) % n;
    if (!items[candidate]?.disabled) {
      return candidate;
    }
  }
  return -1;
}

export function resolveFocusTrapTarget(
  focusablesLength: number,
  activeIndex: number,
  isInsideDialog: boolean,
  isDialogRoot: boolean,
  shiftKey: boolean,
): "dialog" | "first" | "last" | null {
  if (focusablesLength === 0) return "dialog";
  if (shiftKey) {
    if (!isInsideDialog || activeIndex === 0 || isDialogRoot) return "last";
    return null;
  }
  if (!isInsideDialog || activeIndex === focusablesLength - 1) return "first";
  return null;
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as { tagName?: unknown; isContentEditable?: unknown };
  if (el.isContentEditable === true) return true;
  if (typeof el.tagName === "string") {
    const tag = el.tagName.toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
  }
  return false;
}

export function filterPaletteCommands(
  items: readonly PaletteItem[],
  query: string,
): PaletteItem[] {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);

  if (tokens.length === 0) return [...items];

  const scored: Array<{ item: PaletteItem; score: number }> = [];
  for (const item of items) {
    const label = item.label.toLowerCase();
    const haystack = `${label} ${item.group.toLowerCase()} ${(item.subtitle ?? "").toLowerCase()} ${(item.keywords ?? "").toLowerCase()} ${(item.badge ?? "").toLowerCase()}`;
    if (!tokens.every((t) => haystack.includes(t))) continue;
    let score = 10;
    const first = tokens[0] ?? "";
    if (label === first) score = 0;
    else if (label.startsWith(first)) score = 1;
    else if (label.includes(first)) score = 3;
    else if (item.group.toLowerCase().startsWith(first)) score = 5;
    if (item.disabled) score += 20;
    scored.push({ item, score });
  }

  scored.sort((a, b) => a.score - b.score);
  return scored.map((s) => s.item);
}

export function CommandPalette({
  open,
  items,
  onClose,
}: {
  open: boolean;
  items: readonly PaletteItem[];
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const dialogRef = useRef<HTMLElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const scrimDownRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const filtered = useMemo(() => filterPaletteCommands(items, query), [items, query]);

  useEffect(() => {
    setActiveIdx(filtered.findIndex((item) => !item.disabled));
  }, [query, open]);

  useEffect(() => {
    setActiveIdx((prev) => {
      if (prev >= 0 && prev < filtered.length && !filtered[prev]?.disabled) {
        return prev;
      }
      return filtered.findIndex((item) => !item.disabled);
    });
  }, [filtered]);

  useEffect(() => {
    if (!open) return undefined;
    setQuery("");
    const prevFocus =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const rafId = window.requestAnimationFrame(() => {
      inputRef.current?.focus({ preventScroll: true });
    });

    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (e.isComposing) return;
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key !== "Tab" || !dialogRef.current) return;
      const focusables = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      );
      const active = document.activeElement;
      const inside = active instanceof Node && dialogRef.current.contains(active);
      const activeIndex =
        active instanceof HTMLElement ? focusables.indexOf(active) : -1;
      const target = resolveFocusTrapTarget(
        focusables.length,
        activeIndex,
        inside,
        active === dialogRef.current,
        e.shiftKey,
      );
      if (target === "dialog") {
        e.preventDefault();
        dialogRef.current.focus({ preventScroll: true });
      } else if (target === "last") {
        e.preventDefault();
        focusables[focusables.length - 1]?.focus();
      } else if (target === "first") {
        e.preventDefault();
        focusables[0]?.focus();
      }
    };

    window.addEventListener("keydown", onWindowKeyDown);
    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener("keydown", onWindowKeyDown);
      document.body.style.overflow = prevOverflow;
      if (prevFocus && prevFocus.isConnected) {
        prevFocus.focus({ preventScroll: true });
      }
    };
  }, [open]);

  useEffect(() => {
    if (!open || !listRef.current || activeIdx < 0) return;
    listRef.current
      .querySelector<HTMLElement>(`[data-palette-idx="${activeIdx}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [activeIdx, open, filtered.length]);

  if (!open) return null;

  function runItem(item: PaletteItem | undefined) {
    if (!item || item.disabled) return;
    onCloseRef.current();
    item.onSelect();
  }

  function handleKeyDown(e: KeyboardEvent) {
    if (e.isComposing) return;
    if (e.key === "ArrowDown" && filtered.length > 0) {
      e.preventDefault();
      setActiveIdx((i) => stepActivePaletteIndex(filtered, i, 1));
    } else if (e.key === "ArrowUp" && filtered.length > 0) {
      e.preventDefault();
      setActiveIdx((i) => stepActivePaletteIndex(filtered, i, -1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (activeIdx >= 0) {
        runItem(filtered[activeIdx]);
      }
    }
  }

  const activeDescendantId =
    activeIdx >= 0 && filtered[activeIdx] && !filtered[activeIdx].disabled
      ? `cardo-palette-opt-${activeIdx}`
      : undefined;

  return (
    <div
      class="palette-scrim"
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
        ref={dialogRef}
        class="palette-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        data-cardo-entity="command-palette"
        tabIndex={-1}
        onKeyDown={handleKeyDown}
      >
        <div class="palette-input-row">
          <SearchIcon size={15} class="palette-search-icon" />
          <input
            ref={inputRef}
            type="text"
            class="palette-input"
            role="combobox"
            aria-expanded="true"
            aria-controls={PALETTE_LISTBOX_ID}
            aria-activedescendant={activeDescendantId}
            aria-label="Search commands, services, nodes, MCP profiles and models"
            placeholder="Jump to view, launch service, inspect node, or run action..."
            value={query}
            onInput={(e) => setQuery(e.currentTarget.value)}
            autoComplete="off"
            spellcheck={false}
          />
          <button
            type="button"
            class="icon-btn"
            onClick={onClose}
            aria-label="Close command palette"
          >
            <CloseIcon size={13} />
          </button>
        </div>

        <div
          ref={listRef}
          id={PALETTE_LISTBOX_ID}
          class="palette-list"
          role="listbox"
          aria-label="Matching commands"
        >
          {filtered.length === 0 ? (
            <div class="palette-empty">
              No matching views, services, nodes, or actions.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const prev = filtered[idx - 1];
              const isActive = idx === activeIdx && !item.disabled;
              return (
                <div key={item.id}>
                  {!prev || prev.group !== item.group ? (
                    <div class="palette-group-label">{item.group}</div>
                  ) : null}
                  <button
                    id={`cardo-palette-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    aria-disabled={item.disabled || undefined}
                    disabled={item.disabled}
                    data-palette-idx={idx}
                    data-cardo-entity={item.entity}
                    data-cardo-id={item.entityId}
                    class={`palette-item${isActive ? " palette-item-active" : ""}`}
                    onMouseEnter={() => {
                      if (!item.disabled) setActiveIdx(idx);
                    }}
                    onClick={() => runItem(item)}
                  >
                    <div class="palette-item-left">
                      {item.dotTone ? <StatusDot tone={item.dotTone} /> : null}
                      <span class="palette-item-text">
                        <span class="palette-item-label">{item.label}</span>
                        {item.subtitle ? (
                          <span class="palette-item-sub mono">{item.subtitle}</span>
                        ) : null}
                      </span>
                    </div>
                    <div class="palette-item-right">
                      {item.badge ? (
                        <MetaText tone={item.badgeTone ?? "muted"} mono>
                          {item.badge}
                        </MetaText>
                      ) : null}
                      {item.shortcut ? <Kbd>{item.shortcut}</Kbd> : null}
                      {item.external ? (
                        <ArrowUpRightIcon size={13} class="palette-ext-icon" />
                      ) : null}
                    </div>
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div class="palette-foot">
          <span class="cell-inline">
            <Kbd>↑↓</Kbd>
            <span>navigate</span>
          </span>
          <span class="cell-inline">
            <Kbd>↵</Kbd>
            <span>select</span>
          </span>
          <span class="cell-inline">
            <Kbd>esc</Kbd>
            <span>close</span>
          </span>
        </div>
      </aside>
    </div>
  );
}
