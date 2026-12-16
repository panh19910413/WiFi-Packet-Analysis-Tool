// ============ P0-6 目录归档与命名：每源文件分析根目录树 + 时间线可排序命名 ============
// 定位：结果输出目录不能是一堆平铺文件。每个源抓包一个分析根目录，内部按 events/reports/slices 分目录，
// 文件名带时间戳前缀，保证在文件管理器里按名称排序即等于按时间排序。
import type { StreamEvent } from '@/types/pcap';

/** 分析根目录名：<源文件名去扩展名>_<抓包起始时间戳> */
export function analysisRootDir(fileName: string, captureStartMs: number): string {
  const base = fileName.replace(/\.(pcap|pcapng|cap)$/i, '').replace(/[\\/:*?"<>|]/g, '_');
  const d = new Date(captureStartMs || Date.now());
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
  return `${base}_${stamp}`;
}

/** 归档子目录 */
export const ARCHIVE_DIRS = {
  events: 'events',
  slices: 'slices',
  reports: 'reports',
  manifest: 'manifest',
} as const;

/** 时间线可排序文件名：YYYYMMDD-HHmmss-SSS_<级别>_<描述>.<ext> */
export function timelineName(tsMs: number, severity: string, desc: string, ext: string): string {
  const d = new Date(tsMs || Date.now());
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}-${p(d.getMilliseconds(), 3)}`;
  const safe = desc.replace(/[\\/:*?"<>|\s]+/g, '_').slice(0, 40);
  return `${stamp}_${severity}_${safe}.${ext}`;
}

/** 事件归档文件名（含级别/峰值/时刻，便于直读） */
export function eventFileName(e: StreamEvent): string {
  return timelineName(e.startMs, e.severity, `${e.type}_peak${Math.round(e.peakMs)}ms`, 'json');
}

/** 归档路径拼接（统一用 / 分隔，ZIP 与目录树通用） */
export function archivePath(...parts: string[]): string {
  return parts.filter(Boolean).join('/');
}
