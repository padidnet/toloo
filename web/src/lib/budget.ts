// Exact live composer byte-budget accounting from src/protocol/budget.rs.
export type ChatMode = 'public' | 'dm';

export const PUBLIC_MAX_PAYLOAD_BYTES = 3800;
export const PUBLIC_MAX_PLAINTEXT_BYTES = 3796;
export const DM_MAX_PLAINTEXT_BYTES = 3710;
export const WARNING_RATIO = 0.88;
export const MESSAGE_FRAMING_BYTES = 4;

const encoder = new TextEncoder();

export interface BudgetStatus {
  textBytes: number;
  payloadBytes: number;
  maxPayloadBytes: number;
  maxPlaintextBytes: number;
  parts: number;
  ratio: number;
  exceeded: boolean;
  percent: number;
  warning: boolean;
  ringExceeded: boolean;
  partsLabel: string;
}

export function measureMessageBudget(text: string, mode: ChatMode): BudgetStatus {
  const textBytes = encoder.encode(text).length;
  const maxPlaintextBytes = mode === 'dm' ? DM_MAX_PLAINTEXT_BYTES : PUBLIC_MAX_PLAINTEXT_BYTES;
  // 4 B Message framing + 6 B inner header + 80 B crypto overhead in DM mode.
  const overhead = mode === 'dm' ? 4 + 6 + 80 : MESSAGE_FRAMING_BYTES;
  const parts = textBytes === 0 ? 1 : Math.ceil(textBytes / maxPlaintextBytes);
  let currentPlaintext = 0;
  if (textBytes > 0) {
    const remainder = textBytes % maxPlaintextBytes;
    currentPlaintext = remainder === 0 ? maxPlaintextBytes : remainder;
  }
  const payloadBytes = textBytes === 0 ? 0 : currentPlaintext + overhead;
  const ratio = Math.min(1, Math.max(0, payloadBytes / PUBLIC_MAX_PAYLOAD_BYTES));
  const warning = ratio >= WARNING_RATIO;
  const exceeded = parts > 1;
  const ringExceeded = exceeded || ratio >= 1;
  return {
    textBytes,
    payloadBytes,
    maxPayloadBytes: PUBLIC_MAX_PAYLOAD_BYTES,
    maxPlaintextBytes,
    parts,
    ratio,
    exceeded,
    percent: Math.min(100, Math.max(0, ratio * 100)),
    warning,
    ringExceeded,
    partsLabel: parts === 1 ? '1 message' : `${parts} messages`,
  };
}
