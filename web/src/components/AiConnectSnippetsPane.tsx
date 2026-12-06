/**
 * Sanitized 30-second client configuration snippet tabs & copy pane.
 */

import { CheckIcon, CopyIcon } from "./Icons.tsx";
import { EmptyState, MetaText } from "./Primitives.tsx";
import type { ClientSnippetBundle } from "../types/cardo.ts";

export interface AiConnectSnippetsPaneProps {
  snippets: ClientSnippetBundle[];
  activeSnippet: ClientSnippetBundle | null | undefined;
  copiedKey: string | null;
  onSelectClient: (client: string) => void;
  onCopy: (text: string, key?: string) => Promise<boolean> | Promise<void> | void;
}

export function AiConnectSnippetsPane({
  snippets,
  activeSnippet,
  copiedKey,
  onSelectClient,
  onCopy,
}: AiConnectSnippetsPaneProps) {
  return (
          <div class="split-pane">
            <div class="pane-head">
              <h3 class="pane-title">Sanitized Client Snippets</h3>
              {activeSnippet ? (
                <button
                  type="button"
                  class="btn btn-sm"
                  onClick={() =>
                    void onCopy(activeSnippet.snippet, activeSnippet.client)
                  }
                >
                  {copiedKey === activeSnippet.client ? (
                    <>
                      <CheckIcon size={13} />
                      Copied
                    </>
                  ) : (
                    <>
                      <CopyIcon size={13} />
                      Copy Snippet
                    </>
                  )}
                </button>
              ) : null}
            </div>

            {snippets.length === 0 ? (
              <EmptyState text="No client snippets returned by Cardo." />
            ) : (
              <>
                <div
                  class="client-tab-strip"
                  role="group"
                  aria-label="Client configuration snippets"
                >
                  {snippets.map((bundle) => {
                    const isActive = bundle.client === activeSnippet?.client;
                    return (
                      <button
                        key={bundle.client}
                        type="button"
                        aria-pressed={isActive}
                        class={`client-tab${isActive ? " client-tab-active" : ""}`}
                        onClick={() => onSelectClient(bundle.client)}
                      >
                        {bundle.label}
                      </button>
                    );
                  })}
                </div>

                {activeSnippet ? (
                  <>
                    <div class="cell-inline">
                      <MetaText tone="accent" mono>
                        {activeSnippet.transport}
                      </MetaText>
                      <span class="cell-sub" aria-hidden="true">
                        ·
                      </span>
                      <span class="cell-sub mono">
                        {activeSnippet.endpoint_url}
                      </span>
                    </div>
                    <pre class="code-block">
                      <code>{activeSnippet.snippet}</code>
                    </pre>
                    {activeSnippet.notes.length > 0 ? (
                      <ul class="notes-list">
                        {activeSnippet.notes.map((note, idx) => (
                          <li key={idx}>{note}</li>
                        ))}
                      </ul>
                    ) : null}
                  </>
                ) : null}
              </>
            )}
          </div>

  );
}
