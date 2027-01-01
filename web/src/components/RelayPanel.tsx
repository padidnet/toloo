import { createSignal, For, Show } from 'solid-js';
import type { ChatMode } from '../lib/budget';
import { IDENTITY_KINDS, type IdentityKind } from '../lib/corpus';
import type { RelayConnectionState, RelayLogEntry } from '../lib/relay';

export interface RelayPanelProps {
  open: boolean;
  onClose: () => void;
  state: RelayConnectionState;
  detail: string;
  logs: RelayLogEntry[];
  seedHex: string;
  identity: { public_key_hex: string; encryption_key_hex: string } | null;
  runtimeInfo: string;
  wasmError: string;
  onGenerateSeed: () => void;
  onConnect: (relayUri: string, wsBaseUrl: string) => void;
  onDisconnect: () => void;
  onSendHello: () => void;
  identityKind: IdentityKind;
  onIdentityKindChange: (kind: IdentityKind) => void;
  chatMode: ChatMode;
  onChatModeChange: (mode: ChatMode) => void;
}

const RELAY_URI_KEY = 'toloo.web.relayUri';
const WS_BASE_KEY = 'toloo.web.wsBaseUrl';

export function RelayPanel(props: RelayPanelProps) {
  const [relayUri, setRelayUri] = createSignal(localStorage.getItem(RELAY_URI_KEY) ?? '');
  const [wsBaseUrl, setWsBaseUrl] = createSignal(localStorage.getItem(WS_BASE_KEY) ?? '');
  const busy = () => props.state === 'connecting' || props.state === 'handshaking';
  const online = () => props.state === 'connected';

  function updateRelayUri(value: string) {
    setRelayUri(value);
    localStorage.setItem(RELAY_URI_KEY, value);
  }
  function updateWsBaseUrl(value: string) {
    setWsBaseUrl(value);
    localStorage.setItem(WS_BASE_KEY, value);
  }

  return (
    <Show when={props.open}>
      <div class="relay-backdrop" onClick={props.onClose}>
        <div class="relay-panel" onClick={(event) => event.stopPropagation()}>
          <div class="relay-panel-header">
            <div>
              <div class="relay-panel-title">Relay connection</div>
              <div class="relay-panel-subtitle">Outbound Noise_IKpsk2 over WebSocket</div>
            </div>
            <button type="button" class="icon-close" aria-label="Close relay panel" onClick={props.onClose}>
              ✕
            </button>
          </div>

          <div class="relay-status-row">
            <span
              class="relay-dot large"
              classList={{ online: online(), error: props.state === 'error', busy: busy() }}
            />
            <div class="relay-status-text">
              <div class="relay-status-label">{statusLabel(props.state)}</div>
              <div class="relay-status-detail">{props.detail}</div>
            </div>
          </div>

          <label class="field-label" for="relay-uri">
            Relay invite URI
          </label>
          <input
            id="relay-uri"
            class="field-input"
            data-testid="relay-uri"
            placeholder="fanak://relay/host:443?pk=…&psk=…&h=…"
            value={relayUri()}
            onInput={(event) => updateRelayUri(event.currentTarget.value)}
          />

          <label class="field-label" for="relay-ws-base">
            WebSocket origin override (optional)
          </label>
          <input
            id="relay-ws-base"
            class="field-input"
            data-testid="relay-ws-base"
            placeholder="wss://relay.example (default) or ws://127.0.0.1:8080"
            value={wsBaseUrl()}
            onInput={(event) => updateWsBaseUrl(event.currentTarget.value)}
          />

          <div class="identity-box">
            <div class="identity-box-head">
              <span class="field-label inline">Web identity seed</span>
              <button type="button" class="small-button" onClick={props.onGenerateSeed}>
                New identity
              </button>
            </div>
            <div class="mono-line">{props.seedHex}</div>
            <Show when={props.identity}>
              {(identity) => (
                <>
                  <div class="identity-key-row">
                    <span class="identity-key-label">Ed25519</span>
                    <span class="mono-line">{identity().public_key_hex}</span>
                  </div>
                  <div class="identity-key-row">
                    <span class="identity-key-label">X25519</span>
                    <span class="mono-line">{identity().encryption_key_hex}</span>
                  </div>
                </>
              )}
            </Show>
            <div class="field-hint">
              Kept in localStorage for this static web app; the seed is never sent to the relay.
            </div>
          </div>

          <div class="relay-actions">
            <button
              type="button"
              class="primary-button"
              data-testid="relay-connect"
              disabled={busy() || relayUri().trim().length === 0}
              onClick={() => props.onConnect(relayUri(), wsBaseUrl())}
            >
              {busy() ? 'Connecting…' : online() ? 'Reconnect' : 'Connect'}
            </button>
            <button
              type="button"
              class="secondary-button"
              disabled={!online()}
              onClick={props.onSendHello}
            >
              Send Hello
            </button>
            <button
              type="button"
              class="secondary-button"
              disabled={props.state === 'disconnected'}
              onClick={props.onDisconnect}
            >
              Disconnect
            </button>
          </div>

          <div class="prototype-controls">
            <label class="field-label inline" for="viewer-kind">
              Viewer identity kind
            </label>
            <select
              id="viewer-kind"
              class="field-select"
              value={props.identityKind}
              onChange={(event) => props.onIdentityKindChange(event.currentTarget.value as IdentityKind)}
            >
              <For each={IDENTITY_KINDS}>
                {(kind) => <option value={kind}>{kind}</option>}
              </For>
            </select>
            <label class="field-label inline" for="budget-mode">
              Composer budget mode
            </label>
            <select
              id="budget-mode"
              class="field-select"
              value={props.chatMode}
              onChange={(event) => props.onChatModeChange(event.currentTarget.value as ChatMode)}
            >
              <option value="public">Public room · 3,796 B</option>
              <option value="dm">Private DM · 3,710 B</option>
            </select>
          </div>

          <div class="runtime-line">{props.runtimeInfo || props.wasmError || 'Loading wasm runtime…'}</div>

          <div class="relay-log">
            <div class="relay-log-title">Session log</div>
            <Show
              when={props.logs.length > 0}
              fallback={<div class="relay-log-empty">No relay traffic yet.</div>}
            >
              <For each={props.logs.slice(-40)}>
                {(entry) => (
                  <div class={`relay-log-row ${entry.direction}`}>
                    <span class="relay-log-time">{new Date(entry.ts).toLocaleTimeString()}</span>
                    <span class="relay-log-prefix">
                      {entry.direction === 'in' ? '←' : entry.direction === 'out' ? '→' : '•'}
                    </span>
                    <span class="relay-log-text">{entry.text}</span>
                  </div>
                )}
              </For>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}

function statusLabel(state: RelayConnectionState): string {
  switch (state) {
    case 'connected':
      return 'Connected';
    case 'connecting':
      return 'Opening WebSocket';
    case 'handshaking':
      return 'Noise handshake';
    case 'error':
      return 'Connection error';
    default:
      return 'Disconnected';
  }
}
