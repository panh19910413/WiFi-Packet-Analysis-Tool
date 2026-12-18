// ============ 信道占频区间重叠计算 ============
// 邻区干扰不能只比「信道号是否相同」：40/80MHz 宽信道会覆盖相邻窄信道，
// 2.4G 相邻信道（如 ch1/ch2）同样存在频谱重叠，只看信道号会把这类真实竞争判成「无邻区」。

/** 信道带宽（MHz）→ 占频区间半宽（20MHz→10、40→20、80→40、160→80） */
export function chanHalfSpanMhz(bw?: number): number {
  const b = bw && bw > 0 ? bw : 20;
  return b <= 20 ? 10 : b <= 40 ? 20 : b <= 80 ? 40 : 80;
}

/**
 * 两个 BSS 占频区间的重叠比例（0~1）。
 * 分母取「较窄一方」的带宽：40MHz AP 覆盖一个 20MHz AP 时记为 1.0，
 * 因为后者整段信道都被前者占用，干扰是彻底的，不该算成「部分重叠」。
 */
export function overlapRatio(aFreq: number, aBw: number | undefined, bFreq: number, bBw?: number): number {
  const ah = chanHalfSpanMhz(aBw);
  const bh = chanHalfSpanMhz(bBw);
  const span = Math.min(ah, bh) * 2;
  if (span <= 0) return 0;
  const lo = Math.max(aFreq - ah, bFreq - bh);
  const hi = Math.min(aFreq + ah, bFreq + bh);
  if (hi <= lo) return 0;
  return Math.min(1, (hi - lo) / span);
}
