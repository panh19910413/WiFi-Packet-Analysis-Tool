// ============ 多文件 pcap 会话：文件夹内多个抓包按时间线拼接 ============
// 设计要点：
// 1) 每个文件独立解析（各自有 global header / linktype），帧元数据合并后按 tsMs 归并排序；
// 2) 排序后重排全局 index（1..N），并回写每帧的 sourceFileId，供字节回读路由；
// 3) 原始字节仍留在各自 File 对象里（不复制），查看协议树/解密/导出时按 sourceFileId 定位文件再切片；
// 4) 跨文件时间重叠时按 tsMs 稳定排序（同 tsMs 保持文件顺序），不丢帧也不重复。
import type { PcapFrame, PcapSourceInfo, AnalysisSummary, StaApFlow } from '@/types/pcap';
import { parsePcap } from './pcap-parser';
import { detectAnomalies, type DetectionResult } from './diagnostics';

/**
 * 单个源文件：id 稳定（按文件名+大小+序号）。
 * 小文件夹走内存模式（bytes 常驻）；超大目录走 streaming 模式（bytes 为空，只留 file 引用，
 * 帧字节按 sourceFileId 现切）——两者共用同一套路由与导出逻辑，靠 hasSourceBytes 区分。
 */
export interface SourceFile {
  id: string;
  name: string;
  size: number;
  bytes: ArrayBuffer;
  file?: File;
}

/** 该源是否持有内存字节（false 表示超大目录流式源，需异步切片读） */
export function hasSourceBytes(f: SourceFile): boolean {
  return f.bytes.byteLength > 0;
}

/** 会话是否含流式源（超大目录）：任一源无内存字节即需要异步读取链路 */
export function hasStreamFolder(files: SourceFile[]): boolean {
  return files.some((f) => !hasSourceBytes(f) && !!f.file);
}

/**
 * 会话是否走「按需读盘」的流式链路（协议树、批量导出提示共用这一个判据）。
 * 检查器与导出条曾各自写 `!!state.fileHandle && !state.source`：超大文件夹会话没有单一 fileHandle，
 * 只有一批无内存字节的 File 源，于是被判成内存模式——协议树拿空字节解码恒为空，
 * 界面上看着像「这一帧没有协议信息」，实际是判定漏了一类会话。
 */
export function isStreamingSession(src: {
  source: ArrayBuffer | null;
  fileHandle?: unknown;
  sourceFiles: SourceFile[];
}): boolean {
  if (src.source) return false;
  if (src.fileHandle) return true;
  return hasStreamFolder(src.sourceFiles);
}

/** 流式源文件的异步帧读取器：按 sourceFileId 路由到 File 后切片，不整份读入 */
export function makeMultiFileAsyncReader(files: SourceFile[]) {
  const byId = new Map(files.map((x) => [x.id, x.file ?? null]));
  let logged = false;
  return async (f: PcapFrame): Promise<Uint8Array | null> => {
    if (!logged) {
      logged = true;
      if (import.meta.env.DEV) console.log('[multi-file] 文件夹流式读取器启用：按 sourceFileId 切片', byId.size, '个源');
    }
    const file = byId.get(f.sourceFileId ?? '');
    if (!file) return null;
    const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
    const start = ngOff !== undefined ? ngOff : f.offset + 16;
    if (start + f.capturedLen > file.size) return null;
    try {
      const buf = await file.slice(start, start + f.capturedLen).arrayBuffer();
      return new Uint8Array(buf);
    } catch (e) {
      console.warn('[multi-file] 切片读取失败', f.index, e);
      return null;
    }
  };
}

/** 多文件会话的字节读取器：按帧的 sourceFileId 路由到对应文件 */
export function makeMultiFileReader(files: SourceFile[]): (f: PcapFrame) => Uint8Array | null {
  const byId = new Map(files.map((x) => [x.id, new Uint8Array(x.bytes)]));
  return (f) => {
    const u8 = byId.get(f.sourceFileId ?? '');
    if (!u8) return null;
    const ngOff = (f as unknown as { _ngDataOff?: number })._ngDataOff;
    const start = ngOff !== undefined ? ngOff : f.offset + 16;
    if (start + f.capturedLen > u8.length) return null;
    return u8.subarray(start, start + f.capturedLen);
  };
}

/** 单文件解析结果（含该文件自身的 linktype 与告警） */
export interface ParsedFile {
  file: SourceFile;
  frames: PcapFrame[];
  linktype: number;
  warnings: string[];
}

/**
 * 载入文件夹：逐个解析 → 按时间线归并 → 重排 index → 聚合 flows/anomalies。
 * onProgress 用于 UI 展示「已解析 N/M 个文件」。
 */
export async function loadPcapFolder(
  files: File[],
  onProgress?: (p: { done: number; total: number; name: string; frames: number }) => void,
  signal?: AbortSignal,
): Promise<{ summary: AnalysisSummary; sources: SourceFile[] }> {
  const picked = files
    .filter((f) => /\.(pcap|pcapng|cap|dmp)$/i.test(f.name))
    .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN', { numeric: true }));
  if (!picked.length) throw new Error('所选文件夹内没有 .pcap / .pcapng 抓包文件');

  const parsed: ParsedFile[] = [];
  const sources: SourceFile[] = [];
  for (let i = 0; i < picked.length; i++) {
    if (signal?.aborted) throw new DOMException('已取消', 'AbortError');
    const f = picked[i];
    const bytes = await f.arrayBuffer();
    const id = `src_${i}_${f.name}`;
    const r = parsePcap(bytes);
    parsed.push({ file: { id, name: f.name, size: f.size, bytes }, frames: r.frames, linktype: r.linktype, warnings: r.warnings });
    sources.push({ id, name: f.name, size: f.size, bytes });
    onProgress?.({ done: i + 1, total: picked.length, name: f.name, frames: r.frames.length });
    // 让出主线程，保持进度条响应
    await new Promise((res) => setTimeout(res, 0));
  }

  // ---- 时间线归并：按 tsMs 稳定排序（同 tsMs 保持文件顺序） ----
  const tagged: Array<{ f: PcapFrame; src: string; order: number }> = [];
  let order = 0;
  for (const p of parsed) {
    for (const f of p.frames) {
      f.sourceFileId = p.file.id;
      tagged.push({ f, src: p.file.id, order: order++ });
    }
  }
  tagged.sort((a, b) => a.f.tsMs - b.f.tsMs || a.order - b.order);

  // ---- 重排全局 index（1..N），并记录每个源文件在全局时间线中的区间 ----
  const frames: PcapFrame[] = new Array(tagged.length);
  const span = new Map<string, { first: number; last: number; startMs: number; endMs: number; count: number }>();
  for (let i = 0; i < tagged.length; i++) {
    const f = tagged[i].f;
    f.index = i + 1;
    frames[i] = f;
    const s = span.get(f.sourceFileId!);
    if (!s) span.set(f.sourceFileId!, { first: f.index, last: f.index, startMs: f.tsMs, endMs: f.tsMs, count: 1 });
    else { s.last = f.index; s.endMs = f.tsMs; s.count++; }
  }

  const sourceInfos: PcapSourceInfo[] = parsed.map((p) => {
    const s = span.get(p.file.id);
    return {
      id: p.file.id, name: p.file.name, size: p.file.size, linktype: p.linktype,
      startMs: s?.startMs ?? 0, endMs: s?.endMs ?? 0, frames: s?.count ?? 0,
      firstIndex: s?.first ?? 0, lastIndex: s?.last ?? 0,
      warnings: p.warnings,
    };
  });

  const summary = buildMultiSummary(frames, sourceInfos, parsed, sources);
  return { summary, sources };
}

/** 多文件会话摘要：flows/anomalies 与单文件 analyzePcap 同口径，额外带 sources 清单 */
export function buildMultiSummary(
  frames: PcapFrame[],
  sourceInfos: PcapSourceInfo[],
  parsed: ParsedFile[],
  sources: SourceFile[],
): AnalysisSummary {
  const byIdx = new Map(frames.map((f) => [f.index, f]));
  const flowMap = new Map<string, number[]>();
  for (const f of frames) {
    if (!f.staMac || !f.apMac) continue;
    if (f.fcType === 0 && f.subtype !== 8 && f.subtype !== 12 && f.subtype !== 11) continue;
    const key = `${f.staMac}>${f.apMac}`;
    if (!flowMap.has(key)) flowMap.set(key, []);
    flowMap.get(key)!.push(f.index);
  }

  // 多文件会话同样要按 BSSID 回填 SSID：Beacon/Probe Response 的 staMac 被置空、
  // 不属于任何 STA 流，只从流内帧取 ssid 会让所有流显示「ssid 缺失」，与单文件/流式口径不一致。
  const bssidSsid = new Map<string, string>();
  for (const f of frames) {
    if (f.ssid && f.apMac && !bssidSsid.has(f.apMac)) bssidSsid.set(f.apMac, f.ssid);
  }

  const flows: StaApFlow[] = [];
  for (const [key, idxs] of flowMap) {
    if (idxs.length < 3) continue;
    const [staMac, apMac] = key.split('>');
    let up = 0, down = 0, bUp = 0, bDown = 0, retrans = 0, anom = 0;
    let sigSum = 0, sigN = 0;
    let ssid: string | undefined;
    const svcCount = new Map<string, number>();
    for (const i of idxs) {
      const f = byIdx.get(i)!;
      if (f.dir === 'ul') { up++; bUp += f.originalLen; } else if (f.dir === 'dl') { down++; bDown += f.originalLen; }
      if (f.status.includes('retransmit') || f.status.includes('retry-bit')) retrans++;
      if (f.status.length) anom++;
      if (f.ssid) ssid = f.ssid;
      if (f.signalDbmHint !== undefined) { sigSum += f.signalDbmHint; sigN++; }
      if (f.serviceHint) svcCount.set(f.serviceHint, (svcCount.get(f.serviceHint) ?? 0) + 1);
    }
    const first = byIdx.get(idxs[0])!, last = byIdx.get(idxs[idxs.length - 1])!;
    const ratio = retrans / idxs.length;
    const health = Math.max(5, Math.min(100, Math.round(100 - ratio * 300 - anom * 1.5 - (sigN && sigSum / sigN < -70 ? 15 : 0))));
    let dominant: string | undefined; let best = 0;
    for (const [sc, n] of svcCount) if (n > best) { best = n; dominant = sc; }
    flows.push({
      id: key, staMac, apMac, ssid: ssid ?? bssidSsid.get(apMac), frames: idxs,
      upFrames: up, downFrames: down, bytesUp: bUp, bytesDown: bDown,
      firstTs: first.tsMs, lastTs: last.tsMs, durationMs: last.tsMs - first.tsMs,
      retransmits: retrans, anomalyCount: anom, healthScore: health,
      dominantService: dominant,
      signalAvgDbm: sigN ? Math.round(sigSum / sigN) : undefined,
    });
  }
  if (import.meta.env.DEV) {
    const withSsid = flows.filter((f) => f.ssid).length;
    console.log(`[multi-file] 流 ${flows.length} 条，按 BSSID 回填 SSID 后 ${withSsid} 条有 SSID（Beacon 索引 ${bssidSsid.size} 个 BSS）`);
  }
  flows.sort((a, b) => b.frames.length - a.frames.length);

  // 多文件无单一 ArrayBuffer：传 null → 依赖 dissect 的深度标注跳过（与流式模式同口径）
  let det: DetectionResult = { points: [], total: 0, sampled: false };
  try {
    det = detectAnomalies(frames as never, flows, byIdx as never, null);
  } catch (e) {
    console.error('[multi-file] anomaly detection failed', e);
  }

  const warnings: string[] = [];
  const totalSize = sources.reduce((s, x) => s + x.size, 0);
  warnings.push(`多文件会话：${sources.length} 个抓包按时间线拼接，共 ${frames.length.toLocaleString()} 帧`);
  const linktypes = new Set(parsed.map((p) => p.linktype));
  if (linktypes.size > 1) warnings.push(`源文件链路层类型不一致（${[...linktypes].join(' / ')}），跨文件对比时请留意`);
  for (const p of parsed) for (const w of p.warnings) warnings.push(`${p.file.name}：${w}`);

  return {
    fileName: `${sources.length} 个文件 · ${sources[0]?.name ?? ''}${sources.length > 1 ? ' 等' : ''}`,
    fileSize: totalSize,
    linktype: parsed[0]?.linktype ?? 1,
    captureStart: frames[0]?.tsMs ?? 0,
    captureEnd: frames[frames.length - 1]?.tsMs ?? 0,
    totalFrames: frames.length, parsedFrames: frames.length,
    frames, flows, anomalies: det.points, anomalyTotal: det.total, anomalySampled: det.sampled, warnings,
    skippedFrames: 0, parseErrors: [],
    sources: sourceInfos,
  };
}
