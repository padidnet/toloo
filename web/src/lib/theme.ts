// Exact palette from src/client/theme.rs.
export const theme = {
  canvas: '#0A0F15',
  sidebar: '#0D141D',
  sidebarHover: '#121D29',
  sidebarActive: '#152A32',
  header: '#0D151E',
  border: '#1D2B39',
  borderStrong: '#2A3D50',
  pillBg: '#15212D',
  chipBg: '#172532',
  inputBg: '#101A24',
  textPrimary: '#EAF1F8',
  textSoft: '#D3DFEA',
  textSecondary: '#A7B8C9',
  textMuted: '#7F92A7',
  textDim: '#5F7287',
  accent: '#42D9C8',
  accentHover: '#66E8D9',
  accentInk: '#05231F',
  accentSoft: '#123B3B',
  warm: '#F2B36B',
  warmSoft: '#3C2B1A',
  messageHover: '#0F1923',
  messageSelected: '#103238',
  messageSelectedHover: '#143C42',
  selectionBar: '#0B2026',
  checkboxBg: '#0B141D',
  danger: '#E5484D',
  bubbleOther: '#172431',
  bubbleOtherBorder: '#233446',
  bubbleOwn: '#0E5A57',
  bubbleOwnBorder: '#1C7C76',
  bubbleOwnText: '#F2FFFC',
  bubbleOwnMeta: '#B4E9E2',
  avatarText: '#F6FBFF',
} as const;

export const avatarColors = [
  '#1F5F6B',
  '#5B3E8C',
  '#8A4B2A',
  '#2D5C3B',
  '#7A3550',
  '#2F4C7A',
] as const;

export function avatarColor(index: number): string {
  return avatarColors[index % avatarColors.length];
}
