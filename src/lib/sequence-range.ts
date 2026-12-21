// ============ 时序视图时间轴范围 ============
// 时间轴代表的是「这份抓包覆盖了多长时间」，不是「当前可见异常点落在哪一段」。
// 异常点会因上限抽样、泳道未展开、筛选等原因只露出一部分，若用它反推范围，
// 时间轴会随可见数据伸缩（实测 600s 抓包被压成 5s、跨度 5037ms），
// 排障时最关键的「问题发生在整段抓包的哪个位置」这个判断就失真了。
export interface SequenceRange {
  t0: number;
  span: number;
}

export function sequenceRange(
  captureStart: number,
  captureEnd: number,
  frames: Array<{ tsMs: number }>,
  anomalies: Array<{ tsMs: number }>,
): SequenceRange {
  const end = captureEnd || (frames.length ? frames[frames.length - 1].tsMs : 0);
  if (captureStart && end > captureStart) return { t0: captureStart, span: end - captureStart };
  // 无抓包起止时间（老会话/恢复态）时才退回可见异常点范围
  if (!anomalies.length) return { t0: 0, span: 1 };
  let t0 = Infinity;
  let t1 = -Infinity;
  for (const a of anomalies) {
    if (a.tsMs < t0) t0 = a.tsMs;
    if (a.tsMs > t1) t1 = a.tsMs;
  }
  if (!Number.isFinite(t0)) return { t0: 0, span: 1 };
  return { t0, span: Math.max(1, t1 - t0) };
}
