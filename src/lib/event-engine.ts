// ============ P0-4 事件状态机：异常点 → 事件（开始/结束/合并/升级/孤立）============
// 定位：帧级异常点太碎，排障需要「事件」这一层：一次故障从开始到结束是一个事件，
// 相邻同类事件要合并，严重度上升要升级，孤立单点要单独标注，且事件可导出 JSON 供工单流转。
import type { AnomalyPoint, StreamEvent, FrameStatus } from '@/types/pcap';

/** 事件合并窗口：同类异常间隔小于该值视为同一事件（ms） */
export const EVENT_MERGE_GAP_MS = 3000;
/** 孤立事件判定：事件内异常点少于该值且持续时长小于 ORPHAN_DURATION_MS */
export const ORPHAN_MIN_POINTS = 2;
export const ORPHAN_DURATION_MS = 1000;
/** 升级判定：事件内出现 critical 且点数达到该值 */
export const ESCALATE_MIN_POINTS = 3;

const SEV_RANK = { info: 0, warning: 1, critical: 2 } as const;

function maxSeverity(list: AnomalyPoint[]): 'critical' | 'warning' | 'info' {
  let best: 'critical' | 'warning' | 'info' = 'info';
  for (const a of list) if (SEV_RANK[a.severity] > SEV_RANK[best]) best = a.severity;
  return best;
}

/** 主入口：把异常点聚合成事件列表（按开始时间升序） */
export function buildEvents(anomalies: AnomalyPoint[]): StreamEvent[] {
  if (!anomalies.length) return [];

  // 按 flow + type 分组，组内按时间排序
  const groups = new Map<string, AnomalyPoint[]>();
  for (const a of anomalies) {
    const key = `${a.flowId}|${a.type}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(a);
  }

  const events: StreamEvent[] = [];
  for (const [key, list] of groups) {
    const sorted = [...list].sort((x, y) => x.tsMs - y.tsMs);
    let bucket: AnomalyPoint[] = [];

    const flush = () => {
      if (!bucket.length) return;
      events.push(makeEvent(key, bucket));
      bucket = [];
    };

    for (const a of sorted) {
      if (!bucket.length) { bucket.push(a); continue; }
      const prev = bucket[bucket.length - 1];
      // 同类异常间隔在合并窗口内 → 并入同一事件
      if (a.tsMs - prev.tsMs <= EVENT_MERGE_GAP_MS) bucket.push(a);
      else { flush(); bucket.push(a); }
    }
    flush();
  }

  // 跨类型合并：同 flow 内时间高度重叠且类型相同严重度的相邻事件合并
  const merged = mergeOverlapping(events);
  if (import.meta.env.DEV) console.log(`[event-engine] 异常点 ${anomalies.length} 个 → 分组合并后事件 ${merged.length} 个（峰值按窗口内最密 1 秒）`);
  return merged.sort((a, b) => a.startMs - b.startMs);
}

function makeEvent(key: string, points: AnomalyPoint[]): StreamEvent {
  const [flowId, type] = key.split('|');
  const startMs = points[0].tsMs;
  const endMs = points[points.length - 1].tsMs;
  const durationMs = endMs - startMs;
  const severity = maxSeverity(points);
  const frameStart = Math.min(...points.map((p) => p.contextStart));
  const frameEnd = Math.max(...points.map((p) => p.contextEnd));

  // 峰值：原实现把「持续时间」当峰值（峰值列永远等于持续列，等于没有信息）。
  // 这里按窗口内最密的 1 秒给出真实峰值密度，具体类型（RSSI/抖动/重传速率…）
  // 由 event-attribution 在拿到帧与利用率后覆盖成该类型对应的峰值指标。
  const buckets = new Map<number, number>();
  for (const p of points) {
    const sec = Math.floor(p.tsMs / 1000);
    buckets.set(sec, (buckets.get(sec) ?? 0) + 1);
  }
  let peakAtMs = endMs;
  let peakMs = 0;
  for (const [sec, n] of buckets) {
    if (n > peakMs) { peakMs = n; peakAtMs = sec * 1000; }
  }

  // 状态判定
  let state: StreamEvent['state'] = 'closed';
  if (points.length < ORPHAN_MIN_POINTS && durationMs < ORPHAN_DURATION_MS) state = 'orphan';
  else if (severity === 'critical' && points.length >= ESCALATE_MIN_POINTS) state = 'escalated';

  const summary = state === 'orphan'
    ? `孤立异常：${points.length} 个点，持续 ${durationMs}ms`
    : state === 'escalated'
      ? `升级事件：${points.length} 个点，持续 ${durationMs}ms，含严重异常`
      : `事件：${points.length} 个点，持续 ${durationMs}ms`;

  return {
    id: `ev_${key.replace(/[^a-zA-Z0-9]/g, '_')}_${startMs}`,
    flowId,
    type: type as FrameStatus,
    severity,
    state,
    startMs,
    endMs,
    durationMs,
    anomalyIds: points.map((p) => p.id),
    frameStart,
    frameEnd,
    peakMs,
    peakUnit: '点/秒',
    peakLabel: '峰值密度',
    peakAtMs,
    summary,
  };
}

/** 同 flow 内时间重叠且同类型的事件合并（保留最早开始、最晚结束） */
function mergeOverlapping(events: StreamEvent[]): StreamEvent[] {
  const byFlow = new Map<string, StreamEvent[]>();
  for (const e of events) {
    if (!byFlow.has(e.flowId)) byFlow.set(e.flowId, []);
    byFlow.get(e.flowId)!.push(e);
  }

  const out: StreamEvent[] = [];
  for (const [, list] of byFlow) {
    const sorted = [...list].sort((a, b) => a.startMs - b.startMs);
    let cur: StreamEvent | null = null;
    for (const e of sorted) {
      if (!cur) { cur = { ...e }; continue; }
      // 时间重叠且类型相同 → 合并
      if (e.type === cur.type && e.startMs <= cur.endMs) {
        cur.endMs = Math.max(cur.endMs, e.endMs);
        cur.durationMs = cur.endMs - cur.startMs;
        cur.anomalyIds = [...cur.anomalyIds, ...e.anomalyIds];
        cur.frameStart = Math.min(cur.frameStart, e.frameStart);
        cur.frameEnd = Math.max(cur.frameEnd, e.frameEnd);
        cur.peakMs = Math.max(cur.peakMs, e.peakMs);
        cur.peakAtMs = Math.max(cur.peakAtMs, e.peakAtMs);
        cur.severity = SEV_RANK[e.severity] > SEV_RANK[cur.severity] ? e.severity : cur.severity;
        cur.state = 'merged';
        cur.mergedFrom = [...(cur.mergedFrom ?? []), e.id];
        cur.summary = `合并事件：${cur.anomalyIds.length} 个点，持续 ${cur.durationMs}ms`;
      } else {
        out.push(cur);
        cur = { ...e };
      }
    }
    if (cur) out.push(cur);
  }
  return out;
}

/** 事件 → JSON（供工单/归档） */
export function eventsToJson(events: StreamEvent[], fileName: string): string {
  return JSON.stringify({
    schema: 'packetscope.events/v1',
    source: fileName,
    generatedAt: new Date().toISOString(),
    count: events.length,
    events,
  }, null, 2);
}
