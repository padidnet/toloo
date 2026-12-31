import { For, Show } from 'solid-js';
import { AD_SPONSORED_LABEL } from '../lib/badges';
import {
  canDisplaySponsored,
  LANGUAGE_COUNT,
  type IdentityKind,
  type Room,
} from '../lib/corpus';
import { avatarColor } from '../lib/theme';
import type { RelayConnectionState } from '../lib/relay';

export interface WalletView {
  purchased: number;
  earnedAvailable: number;
  earnedPending: number;
  sequence: number;
  unlockDays: number;
  warning: string;
}

export interface SidebarProps {
  rooms: Room[];
  activeIndex: number;
  identityKind: IdentityKind;
  wallet: WalletView;
  sidebarOpen: boolean;
  relayState: RelayConnectionState;
  onSelectRoom: (index: number) => void;
  onClose: () => void;
  onOpenRelay: () => void;
}

export function Sidebar(props: SidebarProps) {
  return (
    <>
      <Show when={props.sidebarOpen}>
        <div class="sidebar-backdrop" onClick={props.onClose} />
      </Show>
      <aside class="sidebar" classList={{ open: props.sidebarOpen }}>
        <div class="sidebar-header">
          <div>
            <div class="brand">Toloo</div>
            <div class="sidebar-summary">
              {props.rooms.length} rooms · {LANGUAGE_COUNT} languages
            </div>
          </div>
          <span class="chip chip-accent">Mock</span>
        </div>
        <div class="room-list" data-testid="room-list">
          <For each={props.rooms}>
            {(room, index) => {
              const active = () => props.activeIndex === index();
              const sponsored = () =>
                room.sponsored && canDisplaySponsored(props.identityKind);
              return (
                <button
                  type="button"
                  class="room-row"
                  classList={{ active: active() }}
                  data-testid="room-row"
                  onClick={() => props.onSelectRoom(index())}
                >
                  <div
                    class="room-avatar"
                    style={{ background: avatarColor(room.avatarTone) }}
                  >
                    {room.avatar}
                  </div>
                  <div class="room-content">
                    <div class="room-title-row">
                      <span class="room-title">{room.title}</span>
                      <Show when={sponsored()}>
                        <span class="sponsored-badge" data-testid="sponsored-badge">
                          {AD_SPONSORED_LABEL}
                        </span>
                      </Show>
                      <span class="room-time">{room.time}</span>
                    </div>
                    <div class="room-preview-row">
                      <span class="room-preview">{room.preview}</span>
                      <Show when={room.unread > 0}>
                        <span class="unread-badge">{room.unread}</span>
                      </Show>
                    </div>
                    <div class="room-meta">{room.rowMeta}</div>
                  </div>
                </button>
              );
            }}
          </For>
        </div>
        <div class="mock-panel">
          <div class="wallet-panel" data-testid="sparks-wallet">
            <div class="wallet-head">
              <span class="wallet-title">Sparks wallet · WSS cached</span>
              <span class="wallet-seq">seq {props.wallet.sequence}</span>
            </div>
            <div class="wallet-values">
              <span data-testid="sparks-purchased">{props.wallet.purchased} purchased</span>
              <span class="wallet-avail" data-testid="sparks-earned-available">
                {props.wallet.earnedAvailable} avail
              </span>
              <span class="wallet-pending" data-testid="sparks-earned-pending">
                {props.wallet.earnedPending} pending
              </span>
            </div>
            <div class="wallet-unlock" data-testid="sparks-pending-unlock">
              {props.wallet.unlockDays > 0
                ? `21-day hold · ${props.wallet.unlockDays}d unlock`
                : 'no pending hold'}
            </div>
          </div>
          <div class="authority-warning" data-testid="authority-warning">
            {props.wallet.warning}
          </div>
          <button type="button" class="relay-button" onClick={props.onOpenRelay}>
            <span class="relay-dot" classList={{ online: props.relayState === 'connected' }} />
            <span>Relay / Noise_IKpsk2 WS</span>
            <span class="relay-state-label">{relayLabel(props.relayState)}</span>
          </button>
        </div>
      </aside>
    </>
  );
}

function relayLabel(state: RelayConnectionState): string {
  switch (state) {
    case 'connected':
      return 'Online';
    case 'connecting':
      return 'Loading';
    case 'handshaking':
      return 'Handshake';
    case 'error':
      return 'Error';
    default:
      return 'Offline';
  }
}
