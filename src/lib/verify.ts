// ============ P0-7 verify 与报告校验：五项门禁 + sha256 清单 ============
// 定位：交付物必须可自证。verify 在导出后跑五项门禁（覆盖/事件/切片/清单/报告），
// 任一项不过就明确报出失败原因，避免把残缺归档当成完整交付。
import type { AnalysisSummary, StreamEvent, VerifyReport } from '@/types/pcap';
import type { SliceWindow } from './event-slice';

/** sha256（WebCrypto；node 测试环境由调用方注入实现） */
export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export interface ManifestEntry {
  path: string;
  bytes: number;
  sha256: string;
}

/** 生成 sha256 清单（JSON 文本） */
export function manifestJson(entries: ManifestEntry[], source: string): string {
  return JSON.stringify({
    schema: 'packetscope.manifest/v1',
    source,
    generatedAt: new Date().toISOString(),
    count: entries.length,
    entries,
  }, null, 2);
}

export interface VerifyInput {
  summary: AnalysisSummary;
  events: StreamEvent[];
  slices: SliceWindow[];
  /** 已生成的产物清单 */
  manifest: ManifestEntry[];
  /** 期望产物数（切片 + 事件 + 报告） */
  expectedArtifacts: number;
  /** 报告是否含必需列/字段 */
  reportsOk: boolean;
  /** 切片回读校验结果：可读切片数 */
  readableSlices: number;
}

/** 五项门禁 */
export function verifyArchive(input: VerifyInput): VerifyReport {
  const failures: string[] = [];

  // 1. 覆盖完整性：解析帧数应等于总帧数（允许 skipped 但需记录）
  const parsed = input.summary.parsedFrames;
  const total = input.summary.totalFrames;
  const skipped = input.summary.skippedFrames ?? 0;
  const coverageOk = parsed + skipped >= total && parsed > 0;
  if (!coverageOk) failures.push(`覆盖不完整：解析 ${parsed} + 跳过 ${skipped} < 总帧 ${total}`);

  // 2. 事件一致性：事件帧范围必须落在已解析帧内
  const maxIdx = Math.max(0, ...input.summary.frames.map((f) => f.index));
  const consistent = input.events.filter((e) => e.frameStart >= 1 && e.frameEnd <= maxIdx && e.frameStart <= e.frameEnd).length;
  const eventsOk = consistent === input.events.length;
  if (!eventsOk) failures.push(`事件不一致：${input.events.length - consistent} 个事件帧范围越界`);

  // 3. 切片可读性
  const slicesOk = input.readableSlices === input.slices.length;
  if (!slicesOk) failures.push(`切片不可读：${input.slices.length - input.readableSlices}/${input.slices.length} 个切片回读失败`);

  // 4. 清单完整性
  const manifestOk = input.manifest.length === input.expectedArtifacts;
  if (!manifestOk) failures.push(`清单不完整：${input.manifest.length} 条 ≠ 期望 ${input.expectedArtifacts}`);

  // 5. 报告完整性
  if (!input.reportsOk) failures.push('报告缺必需列/字段');

  return {
    coverage: { parsed, total, skipped, ok: coverageOk },
    events: { total: input.events.length, consistent, ok: eventsOk },
    slices: { total: input.slices.length, readable: input.readableSlices, ok: slicesOk },
    manifest: { entries: input.manifest.length, expected: input.expectedArtifacts, ok: manifestOk },
    reports: { checked: input.reportsOk ? 1 : 0, ok: input.reportsOk },
    pass: failures.length === 0,
    failures,
  };
}

/** 全局统计报告（JSON） */
export function globalStatsJson(summary: AnalysisSummary, events: StreamEvent[]): string {
  const sev = { critical: 0, warning: 0, info: 0 };
  for (const e of events) sev[e.severity]++;
  return JSON.stringify({
    schema: 'packetscope.stats/v1',
    source: summary.fileName,
    fileSize: summary.fileSize,
    captureStart: summary.captureStart,
    captureEnd: summary.captureEnd,
    durationMs: summary.captureEnd - summary.captureStart,
    totalFrames: summary.totalFrames,
    parsedFrames: summary.parsedFrames,
    skippedFrames: summary.skippedFrames ?? 0,
    flows: summary.flows.length,
    anomalies: summary.anomalies.length,
    events: { total: events.length, ...sev },
    parseErrors: summary.parseErrors ?? [],
    warnings: summary.warnings,
  }, null, 2);
}
