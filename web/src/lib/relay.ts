// Browser WebSocket glue around the Rust/wasm outbound Noise_IKpsk2-over-ws
// session. The Rust bridge owns the Noise handshake, AEAD framing and API
// canonicalization; the browser owns only the socket and reconnect lifecycle.
import { loadTolooWasm, type TolooWasm } from './tolooWasm';

export type RelayConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'handshaking'
  | 'connected'
  | 'error';

export interface RelayStatusEvent {
  state: RelayConnectionState;
  detail: string;
}

export interface RelayLogEntry {
  ts: number;
  direction: 'system' | 'in' | 'out';
  text: string;
}

export interface ConnectOptions {
  relayUri: string;
  wsBaseUrl?: string;
  seed: Uint8Array;
  deviceId: number;
  onState: (state: RelayStatusEvent) => void;
  onLog: (entry: RelayLogEntry) => void;
  onApiMessage?: (message: unknown) => void;
}

const HANDSHAKE_TIMEOUT_MS = 15_000;

export class WebRelayConnection {
  private wasm: TolooWasm | null = null;
  private session: import('@toloo-wasm').WasmNoiseWsSession | null = null;
  private socket: WebSocket | null = null;
  private handshakeDone = false;
  private timeoutId: number | null = null;
  private opts: ConnectOptions | null = null;

  get state(): RelayConnectionState {
    return this.currentState;
  }
  private currentState: RelayConnectionState = 'disconnected';

  private emit(state: RelayConnectionState, detail: string) {
    this.currentState = state;
    this.opts?.onState({ state, detail });
  }

  private log(direction: RelayLogEntry['direction'], text: string) {
    this.opts?.onLog({ ts: Date.now(), direction, text });
  }

  async connect(opts: ConnectOptions): Promise<void> {
    this.disconnect(false);
    this.opts = opts;
    this.emit('connecting', 'Loading wasm transport…');
    try {
      this.wasm = await loadTolooWasm();
      if (!opts.relayUri.trim()) throw new Error('Relay URI is required');
      this.session = new this.wasm.WasmNoiseWsSession(
        opts.relayUri.trim(),
        opts.wsBaseUrl?.trim() || undefined,
        opts.seed,
        opts.deviceId,
        new Uint8Array(),
      );
      const url = this.session.ws_url();
      this.log('system', `ws target ${url}`);
      this.log('system', `Noise_IKpsk2 ${this.session.cipher_mode()} · relay ${this.session.relay_public_key_hex().slice(0, 12)}…`);
      const socket = new WebSocket(url);
      socket.binaryType = 'arraybuffer';
      this.socket = socket;
      this.handshakeDone = false;

      socket.onopen = () => {
        if (!this.session || this.socket !== socket) return;
        this.emit('handshaking', 'WebSocket open · Noise flight 1 sent');
        const first = this.session.first_flight();
        socket.send(first);
        this.log('out', `WS binary ${first.length} B · Noise handshake init`);
        this.timeoutId = window.setTimeout(() => {
          if (!this.handshakeDone) {
            this.emit('error', 'Noise handshake timed out');
            this.disconnect(false);
          }
        }, HANDSHAKE_TIMEOUT_MS);
      };

      socket.onmessage = async (event: MessageEvent) => {
        if (!this.session || this.socket !== socket) return;
        let bytes: Uint8Array;
        if (event.data instanceof ArrayBuffer) {
          bytes = new Uint8Array(event.data);
        } else if (event.data instanceof Blob) {
          bytes = new Uint8Array(await event.data.arrayBuffer());
        } else if (event.data instanceof Uint8Array) {
          bytes = event.data;
        } else {
          this.emit('error', 'Unexpected non-binary relay frame');
          return;
        }
        if (!this.handshakeDone) {
          try {
            const timestamp = this.session.accept_handshake_response(bytes);
            this.handshakeDone = true;
            if (this.timeoutId !== null) window.clearTimeout(this.timeoutId);
            this.timeoutId = null;
            this.emit('connected', `Noise_IKpsk2 established · relay ts ${Math.trunc(timestamp)}`);
            this.log('in', `WS binary ${bytes.length} B · Noise handshake response`);
            const hello = this.wasm!.baseline_hello_message_json();
            const frame = this.session.seal_api_message(hello);
            socket.send(frame);
            this.log('out', `API Hello · ${frame.length} B encrypted frame`);
            opts.onApiMessage?.(JSON.parse(hello));
          } catch (error) {
            this.emit('error', `Handshake failed: ${errorText(error)}`);
            this.log('system', `handshake error: ${errorText(error)}`);
          }
          return;
        }
        try {
          const frames = this.session.open_message(bytes);
          for (const frame of frames) {
            if (frame.api_message) {
              const parsed = JSON.parse(frame.api_message) as Record<string, unknown>;
              const kind = typeof parsed.type === 'string' ? parsed.type : 'api';
              this.log('in', `API ${kind} · stream ${frame.stream_id} · ${frame.payload.length} B`);
              opts.onApiMessage?.(parsed);
            } else {
              this.log('in', `frame type=${frame.frame_type} stream=${frame.stream_id} · ${frame.payload.length} B`);
            }
          }
        } catch (error) {
          this.emit('error', `Frame decrypt failed: ${errorText(error)}`);
          this.log('system', `decrypt error: ${errorText(error)}`);
        }
      };

      socket.onerror = () => {
        if (this.socket !== socket) return;
        this.emit('error', 'WebSocket error');
        this.log('system', 'WebSocket error');
      };

      socket.onclose = (event: CloseEvent) => {
        if (this.socket !== socket) return;
        if (this.timeoutId !== null) window.clearTimeout(this.timeoutId);
        this.timeoutId = null;
        this.socket = null;
        this.session = null;
        this.handshakeDone = false;
        const detail = event.reason ? `closed (${event.code}): ${event.reason}` : `closed (${event.code})`;
        this.emit(this.currentState === 'error' ? 'error' : 'disconnected', detail);
        this.log('system', detail);
      };
    } catch (error) {
      this.emit('error', errorText(error));
      this.log('system', `connect error: ${errorText(error)}`);
    }
  }

  /** Encrypt and send one canonical API message JSON object. */
  sendApiMessage(messageJson: string): boolean {
    if (!this.session || !this.socket || this.socket.readyState !== WebSocket.OPEN || !this.handshakeDone) {
      return false;
    }
    try {
      const frame = this.session.seal_api_message(messageJson);
      this.socket.send(frame);
      this.log('out', `API frame · ${frame.length} B encrypted`);
      return true;
    } catch (error) {
      this.emit('error', `Send failed: ${errorText(error)}`);
      return false;
    }
  }

  disconnect(emitState = true) {
    if (this.timeoutId !== null) {
      window.clearTimeout(this.timeoutId);
      this.timeoutId = null;
    }
    const socket = this.socket;
    this.socket = null;
    this.session = null;
    this.handshakeDone = false;
    if (socket && socket.readyState <= WebSocket.OPEN) {
      try {
        socket.close(1000, 'client disconnect');
      } catch {
        // ignore
      }
    }
    if (emitState) {
      this.emit('disconnected', 'Disconnected');
    }
  }
}

export function errorText(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === 'string') return error;
  try {
    return JSON.stringify(error);
  } catch {
    return String(error);
  }
}
