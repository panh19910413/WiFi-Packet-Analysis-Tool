// ============ P0-5 事件快照切片：事件窗口 → 自包含小 pcap（最短 1s / 重叠合并 / 握手前置）============
// 定位：交付给上游的切片必须「自包含」——拿到就能在 Wireshark 里看懂，
// 因此窗口至少 1s、重叠窗口合并、且把该 STA-AP 的握手帧前置，避免对方还要另找密钥材料。
import type { PcapFrame, StreamEvent } from '@/types/pcap';

/** 事件窗口前后各留的余量（ms） */
export const SLICE_PAD_MS = 1000;
/** 切片最短时长（ms） */
export const SLICE_MIN_MS = 1000;

export interface SliceWindow {
  eventId: string;
  startMs: number;
  endMs: number;
  /** 窗口内帧 index（升序） */
  frameIndexes: number[];
  /** 前置的握手帧 index（自包含） */
  handshakeIndexes: number[];
}

/** 计算事件切片窗口：加余量、保证最短 1s、重叠窗口合并 */
export function buildSliceWindows(events: StreamEvent[], frames: PcapFrame[]): SliceWindow[] {
  if (!events.length || !frames.length) return [];
  const sorted = [...frames].sort((a, b) => a.tsMs - b.tsMs);

  // 1. 每个事件先算出带余量的原始窗口
  const raw = events.map((e) => ({
    eventId: e.id,
    startMs: e.startMs - SLICE_PAD_MS,
    endMs: e.endMs + SLICE_PAD_MS,
  }));

  // 2. 保证最短 1s（以中心为基准向两侧扩）
  for (const w of raw) {
    const span = w.endMs - w.startMs;
    if (span < SLICE_MIN_MS) {
      const pad = (SLICE_MIN_MS - span) / 2;
      w.startMs -= pad;
      w.endMs += pad;
    }
  }

  // 3. 重叠窗口合并（按开始时间排序后线性合并）
  raw.sort((a, b) => a.startMs - b.startMs);
  const merged: Array<{ eventIds: string[]; startMs: number; endMs: number }> = [];
  for (const w of raw) {
    const last = merged[merged.length - 1];
    if (last && w.startMs <= last.endMs) {
      last.endMs = Math.max(last.endMs, w.endMs);
      last.eventIds.push(w.eventId);
    } else {
      merged.push({ eventIds: [w.eventId], startMs: w.startMs, endMs: w.endMs });
    }
  }

  // 4. 填充帧 index + 握手前置
  return merged.map((m) => {
    const inWin = sorted.filter((f) => f.tsMs >= m.startMs && f.tsMs <= m.endMs);
    const staSet = new Set(inWin.map((f) => f.staMac).filter(Boolean) as string[]);
    const apSet = new Set(inWin.map((f) => f.apMac).filter(Boolean) as string[]);
    // 握手帧：同 STA-AP 对的 EAPOL 帧，且早于窗口起点（前置）
    const hs = sorted.filter(
      (f) => f.eapol && f.tsMs < m.startMs && f.staMac && f.apMac && staSet.has(f.staMac) && apSet.has(f.apMac),
    );
    return {
      eventId: m.eventIds[0],
      startMs: m.startMs,
      endMs: m.endMs,
      frameIndexes: inWin.map((f) => f.index),
      handshakeIndexes: hs.map((f) => f.index),
    };
  });
}

/** 时间线可排序命名：YYYYMMDD-HHmmss-SSS_级别_峰值ms.pcap */
export function sliceFileName(w: SliceWindow, severity: string, peakMs: number): string {
  const d = new Date(w.startMs);
  const p = (n: number, w2 = 2) => String(n).padStart(w2, '0');
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}-${p(d.getMilliseconds(), 3)}`;
  return `${stamp}_${severity}_${Math.round(peakMs)}ms.pcap`;
}
