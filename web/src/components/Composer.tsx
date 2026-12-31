import { createMemo } from 'solid-js';
import { measureMessageBudget, type ChatMode } from '../lib/budget';
import { theme } from '../lib/theme';

export interface ComposerProps {
  value: string;
  mode: ChatMode;
  onInput: (value: string) => void;
  onSend: () => void;
  setInputRef: (el: HTMLTextAreaElement) => void;
}

export function Composer(props: ComposerProps) {
  const budget = createMemo(() => measureMessageBudget(props.value, props.mode));
  const ringColor = () => {
    if (budget().ringExceeded) return theme.danger;
    if (budget().warning) return theme.warm;
    return theme.accent;
  };
  const labelColor = () => {
    if (budget().ringExceeded) return theme.danger;
    if (budget().warning) return theme.warm;
    return theme.textMuted;
  };
  const radius = 11;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = () => circumference * (1 - budget().percent / 100);

  function handleKeyDown(event: KeyboardEvent) {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      props.onSend();
    }
  }

  return (
    <div class="composer">
      <div class="composer-input-wrap">
        <textarea
          ref={props.setInputRef}
          class="composer-input"
          data-testid="composer"
          rows={1}
          placeholder="Write a message…"
          value={props.value}
          onInput={(event) => props.onInput(event.currentTarget.value)}
          onKeyDown={handleKeyDown}
        />
      </div>
      <div class="composer-actions">
        <div class="budget-indicator" data-testid="composer-budget">
          <div class="budget-ring" data-testid="composer-budget-ring">
            <svg width="28" height="28" viewBox="0 0 28 28" aria-label={budget().partsLabel}>
              <circle cx="14" cy="14" r={radius} fill="none" stroke={theme.borderStrong} stroke-width="2.5" />
              <circle
                cx="14"
                cy="14"
                r={radius}
                fill="none"
                stroke={ringColor()}
                stroke-width="2.5"
                stroke-linecap="round"
                stroke-dasharray={`${circumference}`}
                stroke-dashoffset={`${dashOffset()}`}
                transform="rotate(-90 14 14)"
              />
            </svg>
          </div>
          <div
            class="budget-parts"
            data-testid="composer-budget-parts"
            style={{ color: labelColor() }}
          >
            {budget().partsLabel}
          </div>
        </div>
        <button type="button" class="send-button" data-testid="send-button" onClick={props.onSend}>
          Send
        </button>
      </div>
    </div>
  );
}
