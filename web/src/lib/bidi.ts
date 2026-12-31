// Exact presentation helpers from src/client/bidi.rs.
export type Direction = 'ltr' | 'rtl';

export function isRtlChar(ch: string): boolean {
  const cp = ch.codePointAt(0) ?? 0;
  return (
    (cp >= 0x0590 && cp <= 0x05ff) ||
    (cp >= 0x0600 && cp <= 0x07bf) ||
    (cp >= 0x07c0 && cp <= 0x08ff) ||
    (cp >= 0xfb1d && cp <= 0xfdff) ||
    (cp >= 0xfe70 && cp <= 0xfeff) ||
    (cp >= 0x1e900 && cp <= 0x1e95f)
  );
}

export function isEmojiChar(ch: string): boolean {
  const cp = ch.codePointAt(0) ?? 0;
  return (
    (cp >= 0x2300 && cp <= 0x23ff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    (cp >= 0x2b00 && cp <= 0x2bff) ||
    (cp >= 0x1f300 && cp <= 0x1faff)
  );
}

export function firstStrongDirection(text: string): Direction {
  for (const ch of text) {
    if (isRtlChar(ch)) return 'rtl';
    if (/\p{L}/u.test(ch)) return 'ltr';
  }
  return 'ltr';
}

export function containsRtl(text: string): boolean {
  for (const ch of text) if (isRtlChar(ch)) return true;
  return false;
}

export function containsLtrLetter(text: string): boolean {
  for (const ch of text) {
    if (!isRtlChar(ch) && /\p{L}/u.test(ch)) return true;
  }
  return false;
}

export function isMixedDirection(text: string): boolean {
  return containsRtl(text) && containsLtrLetter(text);
}

export function isSingleEmoji(text: string): boolean {
  const chars = Array.from(text.trim());
  return chars.length === 1 && isEmojiChar(chars[0]);
}

export function containsEmoji(text: string): boolean {
  for (const ch of text) if (isEmojiChar(ch)) return true;
  return false;
}

export function hasInlineEmoji(text: string): boolean {
  return containsEmoji(text) && !isSingleEmoji(text);
}
