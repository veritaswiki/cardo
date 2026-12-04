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

/**
 * Returns true if keyboard event target is an editable form field where
 * single-key global shortcuts must not intercept typing.
 */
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

/**
 * Pure ranked filter for Command Palette items across views, services, nodes,
 * MCP profiles, models, and quick actions.
 */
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
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const scrimDownRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const filtered = useMemo(() => filterPaletteCommands(items, query), [items, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return undefined;
    setQuery("");
    const prevFocus =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    window.requestAnimationFrame(() => {
      inputRef.current?.focus({ preventScroll: true });
    });
    return () => {
      document.body.style.overflow = prevOverflow;
      if (prevFocus && prevFocus.isConnected) {
        prevFocus.focus({ preventScroll: true });
      }
    };
  }, [open]);

  useEffect(() => {
    if (!open || !listRef.current) return;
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
    if (e.key === "Escape") {
      e.preventDefault();
      onCloseRef.current();
    } else if (e.key === "ArrowDown" && filtered.length > 0) {
      e.preventDefault();
      setActiveIdx((i) => (i + 1) % filtered.length);
    } else if (e.key === "ArrowUp" && filtered.length > 0) {
      e.preventDefault();
      setActiveIdx((i) => (i - 1 + filtered.length) % filtered.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      runItem(filtered[activeIdx]);
    }
  }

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
        class="palette-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        data-cardo-entity="command-palette"
        onKeyDown={handleKeyDown}
      >
        <div class="palette-input-row">
          <SearchIcon size={15} class="palette-search-icon" />
          <input
            ref={inputRef}
            type="text"
            class="palette-input"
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

        <div ref={listRef} class="palette-list" role="listbox" aria-label="Matching commands">
          {filtered.length === 0 ? (
            <div class="palette-empty">
              No matching views, services, nodes, or actions.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const prev = filtered[idx - 1];
              const isActive = idx === activeIdx;
              return (
                <div key={item.id}>
                  {!prev || prev.group !== item.group ? (
                    <div class="palette-group-label">{item.group}</div>
                  ) : null}
                  <button
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    disabled={item.disabled}
                    data-palette-idx={idx}
                    data-cardo-entity={item.entity}
                    data-cardo-id={item.entityId}
                    class={`palette-item${isActive ? " palette-item-active" : ""}`}
                    onMouseEnter={() => setActiveIdx(idx)}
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
