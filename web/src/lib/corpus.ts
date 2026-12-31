// Deterministic 150-room / 30-language mock corpus matching src/client/data.rs.
import { firstStrongDirection, isSingleEmoji, type Direction } from './bidi';
import { PACKS } from './corpus-data';

export const LANGUAGE_COUNT = 30;
export const ROOMS_PER_LANGUAGE = 5;
export const ROOM_COUNT = LANGUAGE_COUNT * ROOMS_PER_LANGUAGE;

const EMOJIS = ['🚀', '✨', '🌍', '✅', '🔥', '💬', '🌙', '🎉', '🧠', '☕'] as const;

export const MIXED_LINES = [
  'Hello everyone 👋 — سلام به همه!',
  'Bienvenue à tous — 欢迎加入!',
  'Good morning — صبح بخیر — おはようございます',
  'Toloo 2.0 — Привет мир — مرحبا بالعالم',
  '¡Hola equipo! مرحبا بالفريق',
  'Bom dia — 早上好 — शुभ प्रभात',
  'こんにちは — Bonjour — सुप्रभात',
  'Merhaba — 안녕하세요 — Welcome!',
  'Olá pessoal — שלום לכולם',
  'Ciao a tutti — नमस्ते सबको',
  'Xin chào — สวัสดี — Grüß Gott',
  'Dobrý den — Γεια σας — สวัสดีครับ',
] as const;

const MIXED_POS4 = 'Toloo 2.0 — سلام دنیا — welcome 🌍';
const MIXED_NAMES = [
  'Maya',
  'سارا',
  '小明',
  'أحمد',
  'Camille',
  'Luca',
  'Анна',
  'ゆうき',
  '지우',
  'Priya',
  'דנה',
  'Amina',
] as const;

export type IdentityKind =
  | 'Standard'
  | 'Personal'
  | 'Organization'
  | 'Community'
  | 'Government'
  | 'Unofficial';

export const IDENTITY_KINDS: IdentityKind[] = [
  'Standard',
  'Personal',
  'Organization',
  'Community',
  'Government',
  'Unofficial',
];

export type RoomKind = 'Native' | 'Mixed';

export interface MessageMedia {
  media_kind: number;
  blake3_hash: string;
  thumbhash: Uint8Array;
  alt: string;
}

export interface Message {
  id: number;
  author: string;
  senderInitial: string;
  text: string;
  time: string;
  own: boolean;
  direction: Direction;
  singleEmoji: boolean;
  senderKind: IdentityKind;
  affiliate: boolean;
  media: MessageMedia | null;
}

export interface Room {
  id: number;
  languageCode: string;
  languageName: string;
  languageBadge: string;
  title: string;
  kind: RoomKind;
  direction: Direction;
  members: number;
  avatarTone: number;
  avatar: string;
  youLabel: string;
  headerMeta: string;
  rowMeta: string;
  messages: Message[];
  preview: string;
  time: string;
  unread: number;
  sponsored: boolean;
}

export function initialOf(name: string): string {
  return Array.from(name)[0] ?? '?';
}

const MASK64 = (1n << 64n) - 1n;
const U64_C1 = 0x9e3779b97f4a7c15n;
const U64_C2 = 0xbf58476d1ce4e5b9n;
const U64_C3 = 0x94d049bb133111ebn;
const SEED_CONST = 0x7a100f00d15ea5e5n;

class Rng {
  private state: bigint;
  constructor(seed: bigint) {
    this.state = seed & MASK64;
  }
  nextU64(): bigint {
    this.state = (this.state + U64_C1) & MASK64;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * U64_C2) & MASK64;
    z = ((z ^ (z >> 27n)) * U64_C3) & MASK64;
    return (z ^ (z >> 31n)) & MASK64;
  }
  range(upper: number): number {
    return Number(this.nextU64() % BigInt(upper));
  }
}

function pad2(value: number): string {
  return value.toString().padStart(2, '0');
}

function generateRoom(roomId: number, pack: (typeof PACKS)[number], variant: number, kind: RoomKind): Room {
  const seed =
    (SEED_CONST ^ ((BigInt(roomId + 1) * U64_C1) & MASK64)) & MASK64;
  const rng = new Rng(seed);
  const direction: Direction = pack.rtl ? 'rtl' : 'ltr';
  const count = 28 + rng.range(13);
  const emojiStart = rng.range(EMOJIS.length);
  const mixedOffset = rng.range(MIXED_LINES.length);
  const timeBase = 8 * 60 + 15 + (roomId % 11);

  const messages: Message[] = [];
  for (let index = 0; index < count; index++) {
    let author: string;
    let rawText: string;
    if (kind === 'Native') {
      author = pack.names[rng.range(pack.names.length)];
      rawText = pack.lines[rng.range(pack.lines.length)];
    } else {
      author = MIXED_NAMES[rng.range(MIXED_NAMES.length)];
      rawText = MIXED_LINES[(index + mixedOffset) % MIXED_LINES.length];
    }

    let text: string;
    if (index === 1) {
      text = EMOJIS[(emojiStart + roomId) % EMOJIS.length];
    } else if (index === 3) {
      const line =
        kind === 'Native'
          ? pack.lines[rng.range(pack.lines.length)]
          : MIXED_LINES[(index + mixedOffset) % MIXED_LINES.length];
      const emoji = EMOJIS[(emojiStart + roomId + 3) % EMOJIS.length];
      text = `${line} ${emoji}`;
    } else if (index === 4 && (direction === 'rtl' || kind === 'Mixed')) {
      text = MIXED_POS4;
    } else {
      text = rawText;
    }

    const minutes = timeBase + index * 2;
    const time = `${pad2(Math.floor(minutes / 60) % 24)}:${pad2(minutes % 60)}`;
    const messageDirection = firstStrongDirection(text);
    const singleEmoji = isSingleEmoji(text);
    const senderKind: IdentityKind =
      roomId === 0 ? IDENTITY_KINDS[index % IDENTITY_KINDS.length] : 'Standard';
    const affiliate = roomId === 0 && index % 6 === 1;

    messages.push({
      id: roomId * 1000 + index + 1,
      author,
      senderInitial: initialOf(author),
      text,
      time,
      own: false,
      direction: messageDirection,
      singleEmoji,
      senderKind,
      affiliate,
      media: null,
    });
  }

  const title =
    kind === 'Mixed' ? `${pack.name} · Global Lounge` : pack.titles[variant];
  const avatar = Array.from(title)[0] ?? '?';
  const last = messages[messages.length - 1];
  const members = 6 + rng.range(360);
  const languageBadge = pack.code.toUpperCase();
  const headerMeta = `${pack.name} · ${members} members · ${kind}`;
  const rowMeta = `${pack.name} · ${members} members`;
  const unread =
    roomId === 0 ? 0 : rng.range(3) === 0 ? 1 + rng.range(9) : 0;

  return {
    id: roomId,
    languageCode: pack.code,
    languageName: pack.name,
    languageBadge,
    title,
    kind,
    direction,
    members,
    avatarTone: roomId % 6,
    avatar,
    youLabel: pack.you,
    headerMeta,
    rowMeta,
    messages,
    preview: last.text,
    time: last.time,
    unread,
    sponsored: roomId === 1,
  };
}

export function generateCorpus(): Room[] {
  const rooms: Room[] = [];
  for (let packIndex = 0; packIndex < PACKS.length; packIndex++) {
    const pack = PACKS[packIndex];
    for (let variant = 0; variant < ROOMS_PER_LANGUAGE; variant++) {
      const roomId = packIndex * ROOMS_PER_LANGUAGE + variant;
      const kind: RoomKind = variant === ROOMS_PER_LANGUAGE - 1 ? 'Mixed' : 'Native';
      rooms.push(generateRoom(roomId, pack, variant, kind));
    }
  }
  return rooms;
}

export function canDisplaySponsored(kind: IdentityKind): boolean {
  return kind === 'Standard' || kind === 'Unofficial';
}

export function nextMessageIdFor(rooms: Room[]): number {
  let max = 0;
  for (const room of rooms) {
    for (const message of room.messages) {
      if (message.id > max) max = message.id;
    }
  }
  return max + 1;
}

export function normalizeMessage(raw: string): string {
  return raw.trim().split(/\s+/u).filter(Boolean).join(' ');
}
