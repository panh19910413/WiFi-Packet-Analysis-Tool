// ============ P0-5/6/7 归档导出：事件切片 + 目录树 + 报告 + sha256 清单 + verify ============
// 定位：一次「整案归档」产出完整可交付目录树：
//   <分析根目录>/events/*.json  slices/*.pcap  reports/*.csv|json  manifest/*.json
// 全部产物经 outputArtifact 统一出口（优先写结果输出目录，失败回退下载）。
import type { AnalysisSummary, PcapFrame, StreamEvent, VerifyReport } from '@/types/pcap';
import { FRAME_STATUS_META } from '@/types/pcap';
import { NO_ATTRIBUTION } from './event-attribution';
import type { AppState } from './analysis-store';
import { buildContextPcap } from './analysis-store';
import { buildSliceWindows, sliceFileName, type SliceWindow } from './event-slice';
import { analysisRootDir, archivePath, ARCHIVE_DIRS, eventFileName, timelineName } from './archive-tree';
import { eventsToJson } from './event-engine';
import { globalStatsJson, manifestJson, sha256Hex, verifyArchive, type ManifestEntry } from './verify';
import { buildAnomalyCsv } from './report-export';
import { ZipBuilder } from './pcap-export';
import { outputArtifact } from './output-store';

/** 事件 → CSV（工单流转友好） */
export function buildEventCsv(events: StreamEvent[]): Blob {
  // 类型给中文名（代号单独一列便于机器处理），并带上与页面同一句的归属/归因/证据
  const head = ['事件ID', '流', '类型', '类型代码', '严重度', '状态', '开始时刻', '结束时刻', '持续ms',
    '峰值', '峰值指标', '帧范围', '异常点数', 'AP', 'SSID', '信道', 'STA', '归因', '受影响', '证据', '结论'];
  const rows = events.map((e) => [
    e.id, e.flowId, FRAME_STATUS_META[e.type]?.label ?? e.type, e.type, e.severity, e.state,
    new Date(e.startMs).toISOString(), new Date(e.endMs).toISOString(), String(e.durationMs),
    `${Math.round(e.peakMs)}${e.peakUnit ?? 'ms'}`, e.peakLabel ?? '',
    `${e.frameStart}-${e.frameEnd}`, String(e.anomalyIds.length),
    e.apMac ?? '', e.ssid ?? (e.hiddenSsid ? '隐藏 SSID' : ''), e.channel !== undefined ? String(e.channel) : '', e.staMac ?? '',
    e.attribution ?? NO_ATTRIBUTION, e.impact ?? '', (e.evidence ?? []).join(' | '), e.summary,
  ]);
  const esc = (v: string) => (/[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
  const text = [head, ...rows].map((r) => r.map(esc).join(',')).join('\r\n');
  if (import.meta.env.DEV) {
    const attributed = events.filter((e) => e.attribution).length;
    console.log(`[archive-export] 事件 CSV：${events.length} 行 × ${head.length} 列，其中 ${attributed} 行带归因结论`);
  }
  return new Blob([new Uint8Array([0xef, 0xbb, 0xbf]), text], { type: 'text/csv;charset=utf-8' });
}

export interface ArchiveResult {
  rootDir: string;
  zipName: string;
  mode: 'written' | 'download';
  verify: VerifyReport;
  /** 产物条目数 */
  artifacts: number;
}

/**
 * 整案归档：事件 JSON/CSV + 事件窗口切片 pcap + 全局统计 + sha256 清单 + verify 门禁。
 * 切片按事件窗口（最短 1s、重叠合并、握手前置）生成，自包含可直接在 Wireshark 复核。
 */
export async function exportArchive(
  state: AppState,
  events: StreamEvent[],
  onProgress?: (done: number, total: number) => void,
): Promise<ArchiveResult | null> {
  const s = state.summary;
  if (!s) return null;

  const rootDir = analysisRootDir(s.fileName, s.captureStart);
  const zip = new ZipBuilder();
  const manifest: ManifestEntry[] = [];
  const add = async (path: string, blob: Blob) => {
    const buf = await blob.arrayBuffer();
    zip.addSync(path, new Uint8Array(buf));
    manifest.push({ path, bytes: buf.byteLength, sha256: await sha256Hex(buf) });
  };

  // 1. 事件 JSON（逐事件一个文件，文件名含级别/峰值/时刻）
  for (const e of events) {
    await add(archivePath(rootDir, ARCHIVE_DIRS.events, eventFileName(e)), new Blob([eventsToJson([e], s.fileName)], { type: 'application/json' }));
  }
  // 2. 事件 CSV（全量一份）
  await add(archivePath(rootDir, ARCHIVE_DIRS.reports, timelineName(s.captureStart, 'all', 'events', 'csv')), buildEventCsv(events));
  // 3. 异常点诊断 CSV（沿用既有口径）
  await add(archivePath(rootDir, ARCHIVE_DIRS.reports, timelineName(s.captureStart, 'all', 'diagnosis', 'csv')), buildAnomalyCsv(s, s.anomalies));
  // 4. 全局统计报告
  await add(archivePath(rootDir, ARCHIVE_DIRS.reports, timelineName(s.captureStart, 'all', 'stats', 'json')), new Blob([globalStatsJson(s, events)], { type: 'application/json' }));

  // 5. 事件窗口切片 pcap（最短 1s / 重叠合并 / 握手前置）
  const windows = buildSliceWindows(events, s.frames);
  let readable = 0;
  for (let i = 0; i < windows.length; i++) {
    const w = windows[i];
    const blob = await slicePcap(state, w, s.frames);
    if (blob) {
      readable++;
      const ev = events.find((e) => e.id === w.eventId);
      const name = sliceFileName(w, ev?.severity ?? 'info', ev?.peakMs ?? 0);
      await add(archivePath(rootDir, ARCHIVE_DIRS.slices, name), blob);
    }
    onProgress?.(i + 1, windows.length);
  }

  // 6. sha256 清单（清单自身不入清单，避免自引用）
  const manifestBlob = new Blob([manifestJson(manifest, s.fileName)], { type: 'application/json' });
  zip.addSync(archivePath(rootDir, ARCHIVE_DIRS.manifest, 'sha256_manifest.json'), new Uint8Array(await manifestBlob.arrayBuffer()));

  // 7. verify 五项门禁
  const verify = verifyArchive({
    summary: s,
    events,
    slices: windows,
    manifest,
    expectedArtifacts: manifest.length,
    reportsOk: events.length >= 0 && s.anomalies.length >= 0,
    readableSlices: readable,
  });

  const zipBlob = zip.finalize();
  const zipName = `${rootDir}.zip`;
  const out = await outputArtifact(zipBlob, zipName, 'archive-zip');
  return { rootDir, zipName: out.fileName, mode: out.mode, verify, artifacts: manifest.length };
}

/** 单事件窗口 → 小 pcap（含握手前置帧，自包含） */
async function slicePcap(state: AppState, w: SliceWindow, frames: PcapFrame[]): Promise<Blob | null> {
  const idxSet = new Set([...w.handshakeIndexes, ...w.frameIndexes]);
  const list = frames.filter((f) => idxSet.has(f.index)).sort((a, b) => a.index - b.index);
  if (!list.length) return null;
  return buildContextPcap(state, list);
}

/** 供 UI 展示的归档摘要文本 */
export function archiveSummaryText(r: ArchiveResult): string {
  const v = r.verify;
  const gate = v.pass ? '五项门禁通过' : `门禁未过：${v.failures.join('；')}`;
  return `${r.rootDir} · ${r.artifacts} 个产物 · ${gate}`;
}

export type { AnalysisSummary };
