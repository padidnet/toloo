import { createEffect, Show } from 'solid-js';
import type { MessageMedia } from '../lib/corpus';
import { loadTolooWasm } from '../lib/tolooWasm';

export function MediaPreview(props: { media: MessageMedia }) {
  let canvas: HTMLCanvasElement | undefined;
  const label = () => {
    switch (props.media.media_kind) {
      case 1:
        return 'Photo';
      case 2:
        return 'Video / GIF';
      case 3:
        return 'Audio';
      case 4:
        return 'Document';
      case 5:
        return 'Sticker';
      default:
        return props.media.alt || 'Media';
    }
  };

  createEffect(() => {
    const media = props.media;
    if (!media.thumbhash.length || !canvas) return;
    void (async () => {
      try {
        const mod = await loadTolooWasm();
        const rgba = mod.decode_thumbhash_preview(media.thumbhash);
        const context = canvas?.getContext('2d');
        if (!context) return;
        const pixels = new Uint8ClampedArray(rgba.length);
        pixels.set(rgba);
        context.putImageData(new ImageData(pixels, 32, 32), 0, 0);
      } catch {
        // Preview is optional; keep the media label panel.
      }
    })();
  });

  return (
    <div class="message-media" data-testid="message-media">
      <Show when={props.media.thumbhash.length > 0}>
        <canvas ref={canvas} class="message-media-canvas" width="32" height="32" />
      </Show>
      <span>{label()}</span>
    </div>
  );
}
