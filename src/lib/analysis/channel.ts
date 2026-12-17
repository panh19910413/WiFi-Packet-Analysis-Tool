/**
 * 信道资源分析：按 BSS 估算空口占用（Airtime）、重传占比、管理帧开销与 Jain 公平性。
 *
 * 导出：analyzeChannels(frames: WifiFrame[]): ChannelBssStat[]
 */
import type { ChannelBssStat, ChannelPressure, WifiFrame } from "../types";

const BUCKET_MS = 500;

function pressureOf(ratio: number): ChannelPressure {
  if (ratio < 0.15) return "idle";
  if (ratio < 0.45) return "good";
  if (ratio < 0.75) return "busy";
  return "congested";
}

function suggestionsFor(ratio: number, retryRatio: number, mgmtRatio: number, coChannel: number): string[] {
  const tips: string[] = [];
  if (ratio >= 0.75) tips.push("信道接近饱和，重传与延迟将显著上升；建议调整信道、缩短 Beacon 周期或扩容 AP。");
  else if (ratio >= 0.45) tips.push("空口占用偏高，建议错峰调度或引导部分 STA 漫游至邻频。");
  else if (ratio >= 0.15) tips.push("负载正常，暂无明显瓶颈。");
  else tips.push("信道资源充裕，可承载更多终端或高带宽业务。");
  if (retryRatio >= 0.15) tips.push(`重传占比 ${(retryRatio * 100).toFixed(1)}%，排查干扰源与隐藏节点`);
  if (mgmtRatio >= 0.3) tips.push("管理帧开销偏高，可缩短 Beacon 周期或减少探测请求");
  if (coChannel > 1) tips.push(`同频 BSS 共 ${coChannel} 个，建议做信道规划降低同频干扰`);
  return tips;
}

function jain(values: number[]): number {
  const positive = values.filter((v) => v > 0);
  if (positive.length === 0) return 1;
  const sum = positive.reduce((acc, v) => acc + v, 0);
  const sumSq = positive.reduce((acc, v) => acc + v * v, 0);
  if (sumSq === 0) return 1;
  return (sum * sum) / (positive.length * sumSq);
}

export function analyzeChannels(frames: WifiFrame[]): ChannelBssStat[] {
  if (!frames || frames.length === 0) return [];

  const groups = new Map<string, WifiFrame[]>();
  for (const frame of frames) {
    const bssid = frame.bssid || frame.dst || frame.src;
    if (!bssid || bssid === "ff:ff:ff:ff:ff:ff") continue;
    const list = groups.get(bssid);
    if (list) list.push(frame);
    else groups.set(bssid, [frame]);
  }
  if (groups.size === 0) return [];

  const firstTs = Math.min(...frames.map((f) => f.ts));
  const lastTs = Math.max(...frames.map((f) => f.ts));
  const spanSec = Math.max(0.5, lastTs - firstTs);
  const bucketCount = Math.max(1, Math.min(240, Math.ceil((spanSec * 1000) / BUCKET_MS)));

  const channelCount = new Map<number, number>();
  for (const list of groups.values()) {
    const ch = list.find((f) => f.channel !== null)?.channel;
    if (ch !== null && ch !== undefined) channelCount.set(ch, (channelCount.get(ch) ?? 0) + 1);
  }

  const stats: ChannelBssStat[] = [];

  for (const [bssid, list] of groups) {
    const ssid = list.find((f) => f.note && f.note.startsWith("SSID:"))?.note?.slice(5) ?? null;
    const channel = list.find((f) => f.channel !== null)?.channel ?? 0;
    const airtimeUs = list.reduce((acc, f) => acc + (f.durationUs || 0), 0);
    const airtimeMs = airtimeUs / 1000;
    const airtimeRatio = Math.min(1, airtimeMs / (spanSec * 1000));
    const retries = list.filter((f) => f.retry).length;
    const mgmt = list.filter((f) => f.frameType === "mgmt").length;
    const bytes = list.reduce((acc, f) => acc + (f.wireLen || f.caplen || 0), 0);

    const staSet = new Set<string>();
    for (const f of list) {
      if (f.toDS && f.src) staSet.add(f.src);
      else if (f.fromDS && f.dst) staSet.add(f.dst);
    }

    const timeline = new Array<number>(bucketCount).fill(0);
    for (const f of list) {
      const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor(((f.ts - firstTs) * 1000) / BUCKET_MS)));
      timeline[idx] += (f.durationUs || 0) / 1000 / BUCKET_MS;
    }
    for (let i = 0; i < timeline.length; i += 1) timeline[i] = Math.min(1, timeline[i]);

    const retryRatio = list.length ? retries / list.length : 0;
    const mgmtRatio = list.length ? mgmt / list.length : 0;
    const coChannel = Math.max(0, (channelCount.get(channel) ?? 1) - 1);

    stats.push({
      bssid,
      ssid,
      channel,
      frames: list.length,
      airtimeMs: Math.round(airtimeMs * 10) / 10,
      airtimeRatio,
      retryRatio,
      mgmtRatio,
      jainIndex: jain(Array.from(staSet).map((sta) => list.filter((f) => f.src === sta || f.dst === sta).length)),
      staCount: staSet.size,
      throughputMbps: Math.round(((bytes * 8) / spanSec / 1_000_000) * 100) / 100,
      coChannel,
      pressure: pressureOf(airtimeRatio),
      timeline,
      suggestions: suggestionsFor(airtimeRatio, retryRatio, mgmtRatio, coChannel),
    });
  }

  return stats.sort((a, b) => b.airtimeRatio - a.airtimeRatio);
}
