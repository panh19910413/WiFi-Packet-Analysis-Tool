/**
 * STA-AP 流聚合：按 (STA, AP) 对聚合上下行帧与字节。
 *
 * 导出：buildStreams(frames: WifiFrame[]): StaApStream[]
 */
import type { StaApStream, WifiFrame } from "../types";

const BROADCAST = "ff:ff:ff:ff:ff:ff";

function isUnicast(mac: string): boolean {
  if (!mac || mac === BROADCAST) return false;
  const first = Number.parseInt(mac.slice(0, 2), 16);
  if (!Number.isFinite(first)) return false;
  return (first & 0x01) === 0;
}

/** 从数据帧推导 STA / AP 角色 */
function resolveEndpoints(frame: WifiFrame): { sta: string; ap: string } | null {
  if (frame.frameType !== "data") return null;
  if (frame.toDS && !frame.fromDS) return { sta: frame.src, ap: frame.bssid || frame.dst };
  if (!frame.toDS && frame.fromDS) return { sta: frame.dst, ap: frame.bssid || frame.src };
  if (!frame.toDS && !frame.fromDS) {
    // IBSS / 直连：以 BSSID 作为对端
    if (!isUnicast(frame.src) || !isUnicast(frame.dst)) return null;
    return { sta: frame.src, ap: frame.bssid || frame.dst };
  }
  // WDS 四地址：以 BSSID 为 AP
  if (!isUnicast(frame.src) || !isUnicast(frame.dst)) return null;
  return { sta: frame.src, ap: frame.bssid || frame.dst };
}

interface Accumulator {
  sta: string;
  ap: string;
  bssid: string;
  ssid: string | null;
  upFrames: number;
  downFrames: number;
  upBytes: number;
  downBytes: number;
  firstTs: number;
  lastTs: number;
  retries: number;
  rssiSum: number;
  rssiCount: number;
  channel: number | null;
  encryptedFrames: number;
}

export function buildStreams(frames: WifiFrame[]): StaApStream[] {
  if (!frames?.length) return [];

  const ssidByBssid = new Map<string, string>();
  for (const frame of frames) {
    if (frame.frameType === "mgmt" && frame.note && frame.bssid && !ssidByBssid.has(frame.bssid)) {
      const match = /SSID=([^|]+)/.exec(frame.note);
      if (match) ssidByBssid.set(frame.bssid, match[1].trim());
    }
  }

  const buckets = new Map<string, Accumulator>();

  for (const frame of frames) {
    const endpoints = resolveEndpoints(frame);
    if (!endpoints) continue;
    const { sta, ap } = endpoints;
    const key = `${sta}|${ap}`;
    let acc = buckets.get(key);
    if (!acc) {
      acc = {
        sta,
        ap,
        bssid: frame.bssid || ap,
        ssid: ssidByBssid.get(frame.bssid) ?? null,
        upFrames: 0,
        downFrames: 0,
        upBytes: 0,
        downBytes: 0,
        firstTs: frame.ts,
        lastTs: frame.ts,
        retries: 0,
        rssiSum: 0,
        rssiCount: 0,
        channel: frame.channel,
        encryptedFrames: 0,
      };
      buckets.set(key, acc);
    }

    const uplink = frame.toDS && !frame.fromDS;
    if (uplink) {
      acc.upFrames += 1;
      acc.upBytes += frame.wireLen;
    } else {
      acc.downFrames += 1;
      acc.downBytes += frame.wireLen;
    }
    if (frame.retry) acc.retries += 1;
    if (frame.protectedFrame) acc.encryptedFrames += 1;
    if (frame.rssi !== null) {
      acc.rssiSum += frame.rssi;
      acc.rssiCount += 1;
    }
    if (acc.channel === null && frame.channel !== null) acc.channel = frame.channel;
    if (frame.ts < acc.firstTs) acc.firstTs = frame.ts;
    if (frame.ts > acc.lastTs) acc.lastTs = frame.ts;
    if (!acc.ssid && ssidByBssid.has(frame.bssid)) acc.ssid = ssidByBssid.get(frame.bssid) ?? null;
  }

  const streams: StaApStream[] = [];
  for (const [key, acc] of buckets) {
    streams.push({
      id: key,
      sta: acc.sta,
      ap: acc.ap,
      bssid: acc.bssid,
      ssid: acc.ssid,
      upFrames: acc.upFrames,
      downFrames: acc.downFrames,
      upBytes: acc.upBytes,
      downBytes: acc.downBytes,
      firstTs: acc.firstTs,
      lastTs: acc.lastTs,
      retries: acc.retries,
      avgRssi: acc.rssiCount > 0 ? Math.round(acc.rssiSum / acc.rssiCount) : null,
      channel: acc.channel,
      encryptedFrames: acc.encryptedFrames,
    });
  }

  streams.sort((a, b) => b.upFrames + b.downFrames - (a.upFrames + a.downFrames));
  return streams;
}
