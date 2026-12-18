// ============ 信道占频区间重叠计算 ============
// 邻区干扰不能只比「信道号是否相同」：40/80MHz 宽信道会覆盖相邻窄信道，
// 2.4G 相邻信道（如 ch1/ch2）同样存在频谱重叠，只看信道号会把这类真实竞争判成「无邻区」。

/** 频点（MHz）→ 频段。放在本模块是为了让诊断侧不必 import pcap-parser（那会形成模块环） */
export function freqToBand(mhz: number): '2.4G' | '5G' | '6G' | undefined {
  if (mhz >= 2400 && mhz <= 2500) return '2.4G';
  if (mhz >= 4900 && mhz <= 5925) return '5G';
  if (mhz >= 5950 && mhz <= 7125) return '6G'; // WiFi 6E/7 6GHz
  return undefined;
}

/** 信道号 → 中心频点（MHz）；6GHz 为 5950 + 5n。纯函数，供解析/利用率/诊断三处共用 */
export function channelCenterMhz(ch: number): number | undefined {
  if (ch === 14) return 2484;
  if (ch >= 1 && ch <= 13) return 2407 + ch * 5;
  if (ch >= 34 && ch <= 64) return 5000 + ch * 5;
  if (ch >= 100 && ch <= 233) return 5000 + ch * 5;
  if (ch >= 1 && ch <= 233) return 5950 + (ch - 1) * 5;
  return undefined;
}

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
