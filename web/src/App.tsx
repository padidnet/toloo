import { createMemo, createSignal, onCleanup, onMount, Show } from 'solid-js';
import { Composer } from './components/Composer';
import { Header } from './components/Header';
import { MessageList } from './components/MessageList';
import { RelayPanel } from './components/RelayPanel';
import { Sidebar, type WalletView } from './components/Sidebar';
import type { ChatMode } from './lib/budget';
import { firstStrongDirection, isSingleEmoji } from './lib/bidi';
import {
  generateCorpus,
  nextMessageIdFor,
  normalizeMessage,
  type IdentityKind,
  type Message,
  type Room,
} from './lib/corpus';
import {
  errorText,
  WebRelayConnection,
  type RelayConnectionState,
  type RelayLogEntry,
} from './lib/relay';
import { bytesToHex, hexToBytes, loadTolooWasm } from './lib/tolooWasm';
import { checkSignedWebUpdate, type AvailableWebUpdate } from './lib/update';

const SEED_KEY = 'toloo.web.seed';
const DEVICE_ID_KEY = 'toloo.web.deviceId';
const MOCK_AUTHORITY_WARNING =
  'Custom DirectoryCurator authority 5a5a…5a trusted only by this device — verify the key out of band.';

function safeStorageGet(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}
function safeStorageSet(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // storage can be unavailable in hardened browser modes
  }
}

function randomSeed(): Uint8Array {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  return seed;
}

function loadSeed(): Uint8Array {
  const stored = safeStorageGet(SEED_KEY);
  if (stored && /^[0-9a-f]{64}$/i.test(stored)) {
    try {
      return hexToBytes(stored);
    } catch {
      // ignore corrupt seed
    }
  }
  const seed = randomSeed();
  safeStorageSet(SEED_KEY, bytesToHex(seed));
  return seed;
}

function loadDeviceId(): number {
  const stored = safeStorageGet(DEVICE_ID_KEY);
  if (stored && /^\d+$/.test(stored)) {
    const parsed = Number.parseInt(stored, 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
  }
  const bytes = new Uint32Array(1);
  crypto.getRandomValues(bytes);
  const id = (bytes[0] % 900_000_000) + 1;
  safeStorageSet(DEVICE_ID_KEY, String(id));
  return id;
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
    } finally {
      document.body.removeChild(area);
    }
  }
}

export default function App() {
  const seededRooms = generateCorpus();
  const emptyLaunch = new URLSearchParams(window.location.search).get('empty') === '1';
  const initialRooms = emptyLaunch ? [] : seededRooms;

  const [rooms, setRooms] = createSignal<Room[]>(initialRooms);
  const [activeIndex, setActiveIndex] = createSignal(0);
  const [selectedIds, setSelectedIds] = createSignal<Set<number>>(new Set());
  const [selectionAnchor, setSelectionAnchor] = createSignal<number | null>(null);
  const [composerValue, setComposerValue] = createSignal('');
  const [chatMode, setChatMode] = createSignal<ChatMode>('public');
  const [identityKind, setIdentityKind] = createSignal<IdentityKind>('Standard');
  const [sidebarOpen, setSidebarOpen] = createSignal(false);
  const [relayOpen, setRelayOpen] = createSignal(false);
  const [contextMenu, setContextMenu] = createSignal<{
    x: number;
    y: number;
    messageId: number;
  } | null>(null);

  const [seedBytes, setSeedBytes] = createSignal<Uint8Array>(loadSeed());
  const seedHex = createMemo(() => bytesToHex(seedBytes()));
  const deviceId = loadDeviceId();
  const [identity, setIdentity] = createSignal<{
    public_key_hex: string;
    encryption_key_hex: string;
  } | null>(null);
  const [runtimeInfo, setRuntimeInfo] = createSignal('');
  const [wasmError, setWasmError] = createSignal('');

  const [relayState, setRelayState] = createSignal<RelayConnectionState>('disconnected');
  const [relayDetail, setRelayDetail] = createSignal('Not connected');
  const [relayLogs, setRelayLogs] = createSignal<RelayLogEntry[]>([]);
  const [updateInfo, setUpdateInfo] = createSignal<AvailableWebUpdate | null>(null);
  const relayConnection = new WebRelayConnection();

  let nextMessageId = nextMessageIdFor(initialRooms);
  let composerElement: HTMLTextAreaElement | undefined;
  let messageListElement: HTMLDivElement | undefined;

  const activeRoom = createMemo(() => rooms()[activeIndex()]);
  const selectedCount = createMemo(() => selectedIds().size);
  const selectionActive = createMemo(() => selectedCount() > 0);

  const wallet = createMemo<WalletView>(() => {
    // Mirrors seed_mock_sparks_and_authorities: snapshot (500/200/1000) then
    // delta sequence 2 (+250 purchased, +500 pending).
    return {
      purchased: 750,
      earnedAvailable: 200,
      earnedPending: 1_500,
      sequence: 2,
      unlockDays: 21,
      warning: MOCK_AUTHORITY_WARNING,
    };
  });

  async function refreshIdentity(seed: Uint8Array) {
    try {
      const wasm = await loadTolooWasm();
      setRuntimeInfo(wasm.runtime_info_json());
      setWasmError('');
      const info = JSON.parse(wasm.identity_from_seed(seed)) as {
        public_key_hex: string;
        encryption_key_hex: string;
      };
      setIdentity(info);
    } catch (error) {
      setWasmError(`WASM runtime unavailable: ${errorText(error)}`);
    }
  }

  onMount(() => {
    void refreshIdentity(seedBytes());
    const onPointerDown = () => setContextMenu(null);
    window.addEventListener('pointerdown', onPointerDown);
    const onKeyDown = (event: KeyboardEvent) => handleGlobalKeyDown(event);
    window.addEventListener('keydown', onKeyDown);
    setTimeout(() => composerElement?.focus(), 0);
    const checkUpdate = () => {
      void checkSignedWebUpdate()
        .then((available) => {
          if (available) setUpdateInfo(available);
        })
        .catch(() => {
          // Update checks are best-effort and never block chat startup.
        });
    };
    const initialUpdateTimer = window.setTimeout(checkUpdate, 2000);
    const updateInterval = window.setInterval(checkUpdate, 15 * 60 * 1000);
    onCleanup(() => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
      window.clearTimeout(initialUpdateTimer);
      window.clearInterval(updateInterval);
      relayConnection.disconnect(false);
    });
  });

  function focusComposer() {
    queueMicrotask(() => composerElement?.focus());
  }

  function scrollToBottom() {
    queueMicrotask(() => {
      const el = messageListElement ?? document.querySelector<HTMLDivElement>('.message-list');
      if (el) el.scrollTop = el.scrollHeight;
    });
  }

  function clearSelection() {
    if (selectedIds().size === 0 && selectionAnchor() === null) return;
    setSelectedIds(new Set<number>());
    setSelectionAnchor(null);
  }

  function selectRoom(index: number) {
    if (index < 0 || index >= rooms().length) return;
    setRooms((previous) =>
      previous.map((room, roomIndex) =>
        roomIndex === index && room.unread !== 0 ? { ...room, unread: 0 } : room,
      ),
    );
    setActiveIndex(index);
    clearSelection();
    setSidebarOpen(false);
    setContextMenu(null);
    scrollToBottom();
    focusComposer();
  }

  function toggleMessageSelection(id: number) {
    const next = new Set(selectedIds());
    if (next.delete(id)) {
      if (selectionAnchor() === id) {
        const first = next.values().next();
        setSelectionAnchor(first.done ? null : first.value);
      }
    } else {
      next.add(id);
      setSelectionAnchor(id);
    }
    setSelectedIds(next);
  }

  function selectMessageRange(id: number) {
    const messages = activeRoom()?.messages ?? [];
    const clicked = messages.findIndex((message) => message.id === id);
    if (clicked < 0) return;
    const anchor = selectionAnchor();
    const anchorIndex =
      anchor === null
        ? clicked
        : messages.findIndex((message) => message.id === anchor);
    const start = Math.min(anchorIndex < 0 ? clicked : anchorIndex, clicked);
    const end = Math.max(anchorIndex < 0 ? clicked : anchorIndex, clicked);
    const next = new Set(selectedIds());
    for (const message of messages.slice(start, end + 1)) next.add(message.id);
    if (anchor === null) setSelectionAnchor(id);
    setSelectedIds(next);
  }

  function handleRowClick(event: MouseEvent, id: number) {
    if ((window.getSelection()?.toString() ?? '').length > 0) return;
    event.stopPropagation();
    if (event.shiftKey) selectMessageRange(id);
    else toggleMessageSelection(id);
  }

  function handleCheckboxClick(event: MouseEvent, id: number) {
    event.stopPropagation();
    toggleMessageSelection(id);
  }

  function handleContextMenu(event: MouseEvent, id: number) {
    event.preventDefault();
    event.stopPropagation();
    const menuWidth = 230;
    const menuHeight = selectedCount() > 0 ? 170 : 100;
    const x = Math.max(8, Math.min(event.clientX, window.innerWidth - menuWidth - 8));
    const y = Math.max(8, Math.min(event.clientY, window.innerHeight - menuHeight - 8));
    setContextMenu({ x, y, messageId: id });
  }

  function copySelected() {
    const selected = selectedIds();
    if (selected.size === 0) return;
    const copied = (activeRoom()?.messages ?? [])
      .filter((message) => selected.has(message.id))
      .map((message) => message.text)
      .join('\n');
    if (copied) void copyText(copied);
    setContextMenu(null);
  }

  function deleteSelected() {
    if (selectedIds().size === 0) return;
    const selected = selectedIds();
    const index = activeIndex();
    setRooms((previous) =>
      previous.map((room, roomIndex) => {
        if (roomIndex !== index) return room;
        const messages = room.messages.filter((message) => !selected.has(message.id));
        const last = messages[messages.length - 1];
        return {
          ...room,
          messages,
          preview: last?.text ?? '',
          time: last?.time ?? '',
          unread: 0,
        };
      }),
    );
    clearSelection();
    setContextMenu(null);
    scrollToBottom();
  }

  function sendMessage() {
    const normalized = normalizeMessage(composerValue());
    if (!normalized || rooms().length === 0) return;
    const id = nextMessageId++;
    const index = activeIndex();
    const room = rooms()[index];
    if (!room) return;
    const direction = firstStrongDirection(normalized);
    const message: Message = {
      id,
      author: room.youLabel,
      senderInitial: Array.from(room.youLabel)[0] ?? '?',
      text: normalized,
      time: 'now',
      own: true,
      direction,
      singleEmoji: isSingleEmoji(normalized),
      senderKind: identityKind(),
      affiliate: false,
      media: null,
    };
    setRooms((previous) =>
      previous.map((candidate, roomIndex) =>
        roomIndex === index
          ? {
              ...candidate,
              messages: [...candidate.messages, message],
              preview: normalized,
              time: 'now',
              unread: 0,
            }
          : candidate,
      ),
    );
    setComposerValue('');
    scrollToBottom();
    focusComposer();
  }

  function handleGlobalKeyDown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      if (relayOpen()) {
        setRelayOpen(false);
      } else if (contextMenu()) {
        setContextMenu(null);
      } else if (sidebarOpen()) {
        setSidebarOpen(false);
      } else {
        clearSelection();
      }
      return;
    }
    const target = event.target as HTMLElement | null;
    const editable =
      target &&
      (target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.tagName === 'SELECT' ||
        target.isContentEditable);
    if (editable || selectedIds().size === 0) return;
    if (event.key === 'Delete' || event.key === 'Backspace') {
      event.preventDefault();
      deleteSelected();
    } else if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'c') {
      event.preventDefault();
      copySelected();
    }
  }

  function generateNewSeed() {
    const seed = randomSeed();
    safeStorageSet(SEED_KEY, bytesToHex(seed));
    relayConnection.disconnect();
    setRelayState('disconnected');
    setRelayDetail('Not connected');
    setRelayLogs([]);
    setSeedBytes(seed);
    setIdentity(null);
    void refreshIdentity(seed);
  }

  function connectRelay(relayUri: string, wsBaseUrl: string) {
    setRelayLogs([]);
    void relayConnection.connect({
      relayUri,
      wsBaseUrl: wsBaseUrl.trim() || undefined,
      seed: seedBytes(),
      deviceId,
      onState: (state) => {
        setRelayState(state.state);
        setRelayDetail(state.detail);
      },
      onLog: (entry) => setRelayLogs((logs) => [...logs.slice(-119), entry]),
    });
  }

  function disconnectRelay() {
    relayConnection.disconnect();
  }

  async function sendHello() {
    try {
      const wasm = await loadTolooWasm();
      const hello = wasm.baseline_hello_message_json();
      if (!relayConnection.sendApiMessage(hello)) {
        setRelayDetail('Connect a relay before sending Hello');
      }
    } catch (error) {
      setRelayDetail(`Hello unavailable: ${errorText(error)}`);
    }
  }

  const contextMessage = createMemo(() => {
    const menu = contextMenu();
    if (!menu) return undefined;
    return (activeRoom()?.messages ?? []).find((message) => message.id === menu.messageId);
  });

  return (
    <div class="app">
      <Sidebar
        rooms={rooms()}
        activeIndex={activeIndex()}
        identityKind={identityKind()}
        wallet={wallet()}
        sidebarOpen={sidebarOpen()}
        relayState={relayState()}
        onSelectRoom={selectRoom}
        onClose={() => setSidebarOpen(false)}
        onOpenRelay={() => setRelayOpen(true)}
      />
      <main class="main">
        <Header
          room={activeRoom()}
          selectedCount={selectedCount()}
          onOpenSidebar={() => setSidebarOpen(true)}
          onCancelSelection={clearSelection}
          onCopySelected={copySelected}
          onDeleteSelected={deleteSelected}
          updateVersion={updateInfo()?.version}
          updateChecksum={updateInfo()?.checksum}
          onReloadUpdate={() => window.location.reload()}
        />
        <MessageList
          room={activeRoom()}
          messageListRef={(el) => {
            messageListElement = el;
          }}
          selected={selectedIds()}
          selectionActive={selectionActive()}
          onCheckboxClick={handleCheckboxClick}
          onRowClick={handleRowClick}
          onContextMenu={handleContextMenu}
        />
        <Composer
          value={composerValue()}
          mode={chatMode()}
          onInput={setComposerValue}
          onSend={sendMessage}
          setInputRef={(el) => {
            composerElement = el;
          }}
        />
      </main>

      <Show when={contextMenu()}>
        {(menu) => (
          <div
            class="context-menu"
            data-testid="context-menu"
            style={{ left: `${menu().x}px`, top: `${menu().y}px` }}
            onPointerDown={(event) => event.stopPropagation()}
            onClick={(event) => event.stopPropagation()}
          >
            <button
              type="button"
              class="context-menu-item"
              onClick={() => {
                const text = contextMessage()?.text ?? '';
                if (text) void copyText(text);
                setContextMenu(null);
              }}
            >
              Copy text
            </button>
            <button
              type="button"
              class="context-menu-item"
              onClick={() => {
                toggleMessageSelection(menu().messageId);
                setContextMenu(null);
              }}
            >
              {selectedIds().has(menu().messageId) ? 'Deselect message' : 'Select message'}
            </button>
            <Show when={selectedCount() > 0}>
              <button type="button" class="context-menu-item" onClick={copySelected}>
                Copy selected ({selectedCount()})
              </button>
              <button type="button" class="context-menu-item danger" onClick={deleteSelected}>
                Delete selected ({selectedCount()})
              </button>
            </Show>
          </div>
        )}
      </Show>

      <RelayPanel
        open={relayOpen()}
        onClose={() => setRelayOpen(false)}
        state={relayState()}
        detail={relayDetail()}
        logs={relayLogs()}
        seedHex={seedHex()}
        identity={identity()}
        runtimeInfo={runtimeInfo()}
        wasmError={wasmError()}
        onGenerateSeed={generateNewSeed}
        onConnect={connectRelay}
        onDisconnect={disconnectRelay}
        onSendHello={() => void sendHello()}
        identityKind={identityKind()}
        onIdentityKindChange={setIdentityKind}
        chatMode={chatMode()}
        onChatModeChange={setChatMode}
      />
    </div>
  );
}
