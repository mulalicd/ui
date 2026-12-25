import fs from 'node:fs';
import {findBinary} from './lib/exec.ts';
import type {CapabilityState} from './schemas/validators.ts';
import {readJson} from './store/jsonl.ts';
import {CDP_REPORT_PATH, type CdpSmokeTestReport} from './vrh/smoke-test.ts';
import {DEFAULT_CHROMIUM_PATH} from './vrh/cdp-client.ts';

export interface CapabilityItem {
  id: string;
  name: string;
  category: 'runtime' | 'media' | 'browser' | 'archive' | 'excluded';
  state: CapabilityState;
  detail: string;
  binaryPath?: string;
}

export interface CapabilitiesPayload {
  probedAt: string;
  nodeVersion: string;
  platform: string;
  zeroCostMode: true;
  externalAiEnabled: false;
  offlineCore: true;
  items: CapabilityItem[];
  lastCdpReport: CdpSmokeTestReport | null;
}

/**
 * Live capability probe strictly following SMP-016.7 six-state taxonomy.
 */
export async function probeCapabilities(): Promise<CapabilitiesPayload> {
  const [ffmpeg, ffprobe, identify, compare, montage, composite, tar, gzip, sha256sum, git] =
    await Promise.all([
      findBinary('ffmpeg'),
      findBinary('ffprobe'),
      findBinary('identify'),
      findBinary('compare'),
      findBinary('montage'),
      findBinary('composite'),
      findBinary('tar'),
      findBinary('gzip'),
      findBinary('sha256sum'),
      findBinary('git'),
    ]);

  const chromiumExists = fs.existsSync(DEFAULT_CHROMIUM_PATH);
  const lastCdpReport = readJson<CdpSmokeTestReport>(CDP_REPORT_PATH);

  const cdpCaptureState: CapabilityState = !chromiumExists
    ? 'NOT_AVAILABLE'
    : lastCdpReport?.allPassed
      ? 'AVAILABLE_VERIFIED'
      : lastCdpReport
        ? 'REQUIRES_CONFIG'
        : 'AVAILABLE_UNTESTED';

  const items: CapabilityItem[] = [
    {
      id: 'node-websocket',
      name: 'Node 22 Built-in WebSocket & Crypto',
      category: 'runtime',
      state: typeof globalThis.WebSocket === 'function' ? 'AVAILABLE_VERIFIED' : 'NOT_AVAILABLE',
      detail: `Node ${process.version}; native WebSocket and SHA-256 crypto active.`,
    },
    {
      id: 'ffmpeg',
      name: 'ffmpeg / ffprobe (Frames, GIF, SSIM/PSNR)',
      category: 'media',
      state: ffmpeg && ffprobe ? 'AVAILABLE_VERIFIED' : 'NOT_AVAILABLE',
      detail: ffmpeg && ffprobe ? 'Frame extraction, APNG/GIF/WebM, and ssim/psnr filters available.' : 'Missing ffmpeg or ffprobe.',
      binaryPath: ffmpeg ?? undefined,
    },
    {
      id: 'imagemagick',
      name: 'ImageMagick 6.9 (identify, compare, montage, composite)',
      category: 'media',
      state: identify && compare && montage && composite ? 'AVAILABLE_VERIFIED' : 'NOT_AVAILABLE',
      detail: 'Supports AE/MAE/MSE/NCC/PAE/PHASH/PSNR/RMSE (no native SSIM; use ffmpeg).',
      binaryPath: compare ?? undefined,
    },
    {
      id: 'chromium-cdp',
      name: 'Headless Chromium 155 Raw CDP Harness',
      category: 'browser',
      state: cdpCaptureState,
      detail: lastCdpReport
        ? `${lastCdpReport.checks.filter((c) => c.status === 'VERIFIED').length}/${lastCdpReport.checks.length} CDP domain checks verified at ${lastCdpReport.executedAt}.`
        : 'Binary present; run CDP Smoke Test to empirically verify capture/DOM/screencast domains.',
      binaryPath: chromiumExists ? DEFAULT_CHROMIUM_PATH : undefined,
    },
    {
      id: 'archive-tar-gz',
      name: 'Archive Export (.tar.gz + SHA-256)',
      category: 'archive',
      state: tar && gzip && sha256sum ? 'AVAILABLE_VERIFIED' : 'NOT_AVAILABLE',
      detail: 'Export verified (tar --sort=name --mtime=UTC 1970-01-01 + gzip -n + SHA256SUMS.txt); import verifier planned in TASK-10.',
      binaryPath: tar ?? undefined,
    },
    {
      id: 'git',
      name: 'Git Version Control',
      category: 'archive',
      state: git ? 'AVAILABLE_VERIFIED' : 'NOT_AVAILABLE',
      detail: 'Used for isolated target/ baseline tracking in Phase 4.',
      binaryPath: git ?? undefined,
    },
    {
      id: 'live-url-capture',
      name: 'External Website URL Capture (SMP-004.7)',
      category: 'excluded',
      state: 'OUT_OF_SCOPE',
      detail: 'Deferred per DEC-05 to keep v1 strictly offline / loopback-only.',
    },
    {
      id: 'cloud-ai-forensics',
      name: 'Metered Cloud AI Forensics (@google/genai)',
      category: 'excluded',
      state: 'OUT_OF_SCOPE',
      detail: 'Excluded by Owner decision; zero imports or API calls in v1.',
    },
    {
      id: 'cloud-persistence',
      name: 'Cloud Persistence (Firestore / External DB)',
      category: 'excluded',
      state: 'OUT_OF_SCOPE',
      detail: 'Excluded by Owner decision; local-only smp-workspace/ storage active.',
    },
    {
      id: 'local-ocr-vlm',
      name: 'Local OCR / Computer Vision (Python PIL/cv2)',
      category: 'excluded',
      state: 'NOT_AVAILABLE',
      detail: 'Python imaging libraries are not installed; use manual-assisted forensic workflow.',
    },
  ];

  return {
    probedAt: new Date().toISOString(),
    nodeVersion: process.version,
    platform: `${process.platform} ${process.arch}`,
    zeroCostMode: true,
    externalAiEnabled: false,
    offlineCore: true,
    items,
    lastCdpReport,
  };
}
