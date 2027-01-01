import { Show } from 'solid-js';
import type { Room } from '../lib/corpus';
import { avatarColor } from '../lib/theme';

export interface HeaderProps {
  room: Room | undefined;
  selectedCount: number;
  onOpenSidebar: () => void;
  onCancelSelection: () => void;
  onCopySelected: () => void;
  onDeleteSelected: () => void;
  updateVersion?: string;
  updateChecksum?: string;
  onReloadUpdate?: () => void;
}

export function Header(props: HeaderProps) {
  return (
    <div class="header" classList={{ selection: props.selectedCount > 0 }}>
      <div class="header-left">
        <button
          type="button"
          class="mobile-menu"
          aria-label="Open rooms"
          onClick={props.onOpenSidebar}
        >
          <span />
          <span />
          <span />
        </button>
        <Show when={props.selectedCount === 0}>
          <Show
            when={props.room}
            fallback={<div class="header-title">No rooms yet</div>}
          >
            {(room) => (
              <>
                <div
                  class="header-avatar"
                  style={{ background: avatarColor(room().avatarTone) }}
                >
                  {room().avatar}
                </div>
                <div class="header-room-meta">
                  <div class="header-title">{room().title}</div>
                  <div class="header-subtitle">{room().headerMeta}</div>
                </div>
              </>
            )}
          </Show>
        </Show>
        <Show when={props.selectedCount > 0}>
          <button type="button" class="pill-button" onClick={props.onCancelSelection}>
            Cancel
          </button>
          <div class="selection-summary">
            <div class="selection-count">{props.selectedCount} selected</div>
            <div class="selection-hint">Esc to cancel · Del to delete</div>
          </div>
        </Show>
      </div>
      <div class="header-right">
        <Show when={props.updateVersion}>
          {(version) => (
            <button
              type="button"
              class="pill-button update-pill"
              data-testid="web-update-badge"
              title={props.updateChecksum ? `BLAKE3 ${props.updateChecksum}` : undefined}
              onClick={() => props.onReloadUpdate?.()}
            >
              Update v{version()} · Reload
            </button>
          )}
        </Show>
        <Show when={props.selectedCount > 0}>
          <button type="button" class="pill-button" onClick={props.onCopySelected}>
            Copy
          </button>
          <button type="button" class="pill-button" onClick={props.onDeleteSelected}>
            Delete
          </button>
        </Show>
        <Show when={props.selectedCount === 0 && props.room}>
          {(room) => (
            <div class="header-chips">
              <span class="chip chip-muted">{room().languageBadge}</span>
              <span
                class="chip"
                classList={{
                  'chip-accent': room().direction !== 'rtl',
                  'chip-warm': room().direction === 'rtl',
                }}
              >
                {room().direction === 'rtl' ? 'RTL' : 'LTR'}
              </span>
            </div>
          )}
        </Show>
      </div>
    </div>
  );
}
