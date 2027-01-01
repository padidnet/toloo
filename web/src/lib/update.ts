import { loadTolooWasm } from './tolooWasm';

const RELEASE_BASE =
  'https://raw.githubusercontent.com/padidnet/toloo/refs/heads/release-channel';

export interface ReleaseAssetInfo {
  name: string;
  platform: string;
  size: number;
  blake3: string;
  url: string;
}

export interface VerifiedReleaseInfo {
  version: string;
  epoch: number;
  created_at_ms: number;
  assets: ReleaseAssetInfo[];
}

export interface AvailableWebUpdate {
  version: string;
  epoch: number;
  releaseUrl: string;
  checksum?: string;
  assetName?: string;
  size?: number;
}

export function compareVersions(left: string, right: string): number {
  const a = left.split('.').map((part) => Number.parseInt(part, 10) || 0);
  const b = right.split('.').map((part) => Number.parseInt(part, 10) || 0);
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const delta = (a[index] ?? 0) - (b[index] ?? 0);
    if (delta !== 0) return delta;
  }
  return 0;
}

export async function checkSignedWebUpdate(): Promise<AvailableWebUpdate | null> {
  const wasm = await loadTolooWasm();
  let currentVersion = '0.0.0';
  try {
    const info = JSON.parse(wasm.runtime_info_json()) as { version?: string };
    currentVersion = info.version ?? currentVersion;
  } catch {
    // fall through with conservative comparison
  }
  const [headResponse, proofResponse] = await Promise.all([
    fetch(`${RELEASE_BASE}/release-head.json?ts=${Date.now()}`, { cache: 'no-store' }),
    fetch(`${RELEASE_BASE}/release-head.sig?ts=${Date.now()}`, { cache: 'no-store' }),
  ]);
  if (!headResponse.ok || !proofResponse.ok) return null;
  const [headText, proofText] = await Promise.all([
    headResponse.text(),
    proofResponse.text(),
  ]);
  const verified = JSON.parse(
    wasm.verify_release_head_json(headText, proofText),
  ) as VerifiedReleaseInfo;
  if (compareVersions(verified.version, currentVersion) <= 0) return null;
  const preferred = verified.assets.find((asset) =>
    asset.platform.startsWith('linux-x86_64'),
  );
  return {
    version: verified.version,
    epoch: verified.epoch,
    releaseUrl: `https://github.com/padidnet/toloo/releases/tag/v${verified.version}`,
    checksum: preferred?.blake3,
    assetName: preferred?.name,
    size: preferred?.size,
  };
}
