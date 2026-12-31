import { createEffect, For, Show } from 'solid-js';
import type { Room } from '../lib/corpus';
import { MessageRow } from './MessageRow';

export interface MessageListProps {
  room: Room | undefined;
  messageListRef: (el: HTMLDivElement) => void;
  selected: Set<number>;
  selectionActive: boolean;
  onCheckboxClick: (event: MouseEvent, id: number) => void;
  onRowClick: (event: MouseEvent, id: number) => void;
  onContextMenu: (event: MouseEvent, id: number) => void;
}

export function MessageList(props: MessageListProps) {
  let scroller: HTMLDivElement | undefined;
  props.messageListRef = (el: HTMLDivElement) => {
    scroller = el;
  };
  const setRef = (el: HTMLDivElement) => {
    scroller = el;
    props.messageListRef(el);
  };

  createEffect(() => {
    // Track active room and message count to mirror GPUI scroll_to_end().
    const roomId = props.room?.id;
    const count = props.room?.messages.length ?? 0;
    void roomId;
    void count;
    queueMicrotask(() => {
      if (scroller) scroller.scrollTop = scroller.scrollHeight;
    });
  });

  return (
    <div class="message-list" data-testid="message-list" ref={setRef}>
      <Show
        when={props.room && props.room.messages.length > 0}
        fallback={
          <div class="empty-state">
            {props.room
              ? 'No messages yet.'
              : 'No rooms yet. Launch with mock data for the offline demo corpus.'}
          </div>
        }
      >
        <For each={props.room!.messages}>
          {(message, index) => (
            <MessageRow
              message={message}
              index={index()}
              selected={props.selected.has(message.id)}
              selectionActive={props.selectionActive}
              onCheckboxClick={props.onCheckboxClick}
              onRowClick={props.onRowClick}
              onContextMenu={props.onContextMenu}
            />
          )}
        </For>
      </Show>
    </div>
  );
}
