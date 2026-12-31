import { Show } from 'solid-js';
import { AFFILIATE_MINI_BADGE_SVG, badgeColor, badgeSvg } from '../lib/badges';
import type { Message } from '../lib/corpus';
import { avatarColor } from '../lib/theme';
import { MediaPreview } from './MediaPreview';

export interface MessageRowProps {
  message: Message;
  index: number;
  selected: boolean;
  selectionActive: boolean;
  onCheckboxClick: (event: MouseEvent, id: number) => void;
  onRowClick: (event: MouseEvent, id: number) => void;
  onContextMenu: (event: MouseEvent, id: number) => void;
}

export function MessageRow(props: MessageRowProps) {
  const message = () => props.message;
  const badge = () => badgeSvg(message().senderKind);
  const color = () => badgeColor(message().senderKind);

  return (
    <div
      class="message-row"
      classList={{
        selected: props.selected,
        own: message().own,
        other: !message().own,
        'selection-active': props.selectionActive,
      }}
      data-testid="message-row"
      onClick={(event) => props.onRowClick(event, message().id)}
      onContextMenu={(event) => props.onContextMenu(event, message().id)}
    >
      <button
        type="button"
        class="message-checkbox"
        classList={{ checked: props.selected, floating: props.selectionActive || props.selected }}
        aria-label={props.selected ? 'Deselect message' : 'Select message'}
        onClick={(event) => props.onCheckboxClick(event, message().id)}
      >
        <Show when={props.selected}>✓</Show>
      </button>
      <Show when={!message().own}>
        <div class="message-avatar" style={{ background: avatarColor(props.index) }}>
          {message().senderInitial}
        </div>
      </Show>
      <div
        class="bubble"
        classList={{
          own: message().own,
          other: !message().own,
          selected: props.selected,
          rtl: message().direction === 'rtl',
          ltr: message().direction !== 'rtl',
        }}
      >
        <div class="bubble-meta">
          <span class="bubble-author">{message().author}</span>
          <Show when={badge()}>
            <span
              class="identity-badge"
              data-testid="identity-badge"
              style={{ color: color() ?? undefined }}
              innerHTML={badge() ?? ''}
            />
          </Show>
          <Show when={message().affiliate}>
            <span
              class="affiliate-badge"
              data-testid="affiliate-badge"
              innerHTML={AFFILIATE_MINI_BADGE_SVG}
            />
          </Show>
          <span class="bubble-time">{message().time}</span>
        </div>
        <Show when={message().text.length > 0}>
          <div
            class="bubble-text"
            classList={{ 'single-emoji': message().singleEmoji }}
            data-testid="message-text"
          >
            {message().text}
          </div>
        </Show>
        <Show when={message().media}>
          {(media) => <MediaPreview media={media()} />}
        </Show>
      </div>
    </div>
  );
}
