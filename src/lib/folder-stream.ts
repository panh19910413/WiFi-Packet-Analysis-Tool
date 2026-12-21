// ============ 超大文件夹流式载入：逐文件分块索引 + 分文件帧预算 ============
// 与 multi-file.loadPcapFolder 的区别：
// 1) 绝不把整个文件读进内存 —— 每个文件都走 scanPcapIndex 的 32MB 分块扫描，File.slice 按需读；
// 2) 帧预算按文件分配，而不是「从第一个文件开始一直数到预算耗尽再停」。
//    旧做法在 13 个文件 / 34GB 的目录上只覆盖到前 3 个（约 9GB），后面 10 个文件连一帧都没进来，
//    时间轴、异常表、AP 列表全部只剩开头一段，且界面上看不出漏了文件。
// 3) 每个文件先拿保底额度，剩余额度按文件大小加权，因此**每个文件都一定有代表帧**；
//    预算内被截断的文件单独计数并在 warnings 里点名。
import type { PcapFrame, PcapSourceInfo } from '@/types/pcap';
import { scanPcapIndex, STREAM_THRESHOLD, type FsaFileHandle } from './pcap-index';
import { buildMultiSummary, type ParsedFile, type SourceFile } from './multi-file';

/** 文件夹会话的总帧预算：元数据常驻内存，5M 帧约 2~3GB，超出浏览器易崩 */
export const FOLDER_FRAME_BUDGET = 5_000_000;
/** 文件夹进入流式链路的阈值：超过即逐文件分块索引（不再整份 arrayBuffer） */
export const FOLDER_STREAM_THRESHOLD = STREAM_THRESHOLD;
/** 每个文件的保底帧额度下限：太小会让小文件在汇总里几乎没有代表点 */
const MIN_PER_FILE = 20_000;

const PCAP_RE = /\.(pcap|pcapng|cap|dmp)$/i;

export interface FolderProgress {
  done: number;
  total: number;
  name: string;
  frames: number;
  /** 累计已扫描字节 / 全部文件总大小（字节级进度） */
  bytesRead: number;
  totalBytes: number;
  /** 已索引的文件数（含被预算截断的） */
  coveredFiles: number;
  budget: number;
}

/**
 * 把总帧预算分配到每个文件：先给每个文件保底额度，剩余额度按文件大小加权。
 * 关键性质：返回值每一项都 > 0 —— 任何一个文件都不会因为排在后面而被整体跳过。
 */
export function allocateFrameBudget(
  sizes: number[],
  budget: number = FOLDER_FRAME_BUDGET,
  minPerFile: number = MIN_PER_FILE,
): number[] {
  const n = sizes.length;
  if (!n) return [];
  // 文件多到连保底额度都分不下时退化成均分，仍然保证每个文件都有额度
  const perFile = Math.max(1, Math.floor(budget / n));
  const safeMin = Math.max(1, Math.min(minPerFile, Math.floor(perFile / 2) || 1));
  if (safeMin * n >= budget) return sizes.map(() => perFile);
  const rest = budget - safeMin * n;
  const totalSize = sizes.reduce((a, b) => a + Math.max(1, b), 0);
  return sizes.map((s) => safeMin + Math.floor((rest * Math.max(1, s)) / totalSize));
}

/** 过滤出抓包文件并按名称自然序排列（与 loadPcapFolder 同口径，保证时间线顺序一致） */
export function pickFolderFiles(files: File[]): File[] {
  return files
    .filter((f) => PCAP_RE.test(f.name))
    .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN', { numeric: true }));
}

/**
 * 载入超大文件夹：逐文件分块索引 → 按时间线归并 → 重排全局 index → 复用多文件汇总口径。
 * 源文件只保留 File 引用（不持有字节），帧字节在查看/解密/导出时按 sourceFileId 现切。
 */
export async function loadPcapFolderStreaming(
  files: File[],
  onProgress?: (p: FolderProgress) => void,
  signal?: AbortSignal,
  budget: number = FOLDER_FRAME_BUDGET,
): Promise<{ summary: ReturnType<typeof buildMultiSummary>; sources: SourceFile[]; covered: number; truncatedFiles: string[] }> {
  const picked = pickFolderFiles(files);
  if (!picked.length) throw new Error('所选文件夹内没有 .pcap / .pcapng 抓包文件');

  const quotas = allocateFrameBudget(picked.map((f) => f.size), budget);
  const totalBytes = picked.reduce((a, f) => a + f.size, 0);
  const sources: SourceFile[] = [];
  const parsed: ParsedFile[] = [];
  const allFrames: PcapFrame[] = [];
  const truncatedFiles: string[] = [];
  let bytesDone = 0;
  let framesDone = 0;

  for (let i = 0; i < picked.length; i++) {
    if (signal?.aborted) throw new DOMException('已取消', 'AbortError');
    const f = picked[i];
    const id = `src_${i}_${f.name}`;
    // File 已具备 getFile()：直接作为 FsaFileHandle 使用，全程只按 offset 切片读
    const handle: FsaFileHandle = { getFile: async () => f };
    const before = bytesDone;
    const r = await scanPcapIndex(
      handle,
      (p) => {
        bytesDone = before + p.bytesRead;
        framesDone += 0; // 帧数由 r.frames.length 统计，进度只用字节推进
        onProgress?.({
          done: i, total: picked.length, name: f.name, frames: framesDone,
          bytesRead: bytesDone, totalBytes, coveredFiles: i, budget,
        });
      },
      signal,
      quotas[i],
    );
    bytesDone = before + f.size;
    const fileWarnings: string[] = [];
    for (const w of r.warnings) {
      // scanPcapIndex 的预算是单文件口径（30M 帧），文件夹走分文件配额，这里换成真实原因
      if (w.startsWith('帧数超过索引预算')) { truncatedFiles.push(f.name); continue; }
      if (w.startsWith('大文件流式模式')) continue;
      fileWarnings.push(w);
    }
    sources.push({ id, name: f.name, size: f.size, bytes: new ArrayBuffer(0), file: f });
    parsed.push({ file: sources[sources.length - 1], frames: [], linktype: r.linktype, warnings: fileWarnings });
    for (const fr of r.frames) fr.sourceFileId = id;
    allFrames.push(...r.frames);
    framesDone += r.frames.length;
    onProgress?.({
      done: i + 1, total: picked.length, name: f.name, frames: framesDone,
      bytesRead: bytesDone, totalBytes, coveredFiles: i + 1, budget,
    });
    await new Promise((res) => setTimeout(res, 0));
  }

  // ---- 时间线归并：按 tsMs 稳定排序（同 tsMs 保持文件顺序） ----
  const order = new Map<PcapFrame, number>();
  let k = 0;
  for (const fr of allFrames) order.set(fr, k++);
  allFrames.sort((a, b) => a.tsMs - b.tsMs || (order.get(a) ?? 0) - (order.get(b) ?? 0));

  const span = new Map<string, { first: number; last: number; startMs: number; endMs: number; count: number }>();
  for (let i = 0; i < allFrames.length; i++) {
    const fr = allFrames[i];
    fr.index = i + 1;
    const id = fr.sourceFileId!;
    const s = span.get(id);
    if (!s) span.set(id, { first: fr.index, last: fr.index, startMs: fr.tsMs, endMs: fr.tsMs, count: 1 });
    else { s.last = fr.index; s.endMs = fr.tsMs; s.count++; }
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

  const summary = buildMultiSummary(allFrames, sourceInfos, parsed, sources);
  summary.warnings.unshift(
    `大目录流式载入：${picked.length} 个文件 / ${(totalBytes / 1024 ** 3).toFixed(1)}GB，逐文件分块索引（不整份读入内存）`,
    `帧预算 ${budget.toLocaleString()} 按文件分配，每个文件至少保留 ${Math.min(...quotas).toLocaleString()} 帧，已覆盖 ${picked.length}/${picked.length} 个文件`,
  );
  if (truncatedFiles.length) {
    summary.warnings.push(`以下文件受预算限制只索引了前段：${truncatedFiles.join('、')}`);
  }
  if (import.meta.env.DEV) {
    console.log(`[folder-stream] ${picked.length} 个文件，配额 ${quotas.join('/')}，实际帧 ${allFrames.length}，截断 ${truncatedFiles.length} 个`);
  }
  return { summary, sources, covered: picked.length, truncatedFiles };
}
