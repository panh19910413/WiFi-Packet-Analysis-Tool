// ============ BSS 扫描：管理帧（Beacon / Probe Response）聚合出 BSS 清单、伪 AP 判定与漫游轨迹 ============
import type {
  BssEntry,
  BssScanResult,
  DeviceEntry,
  PcapFrame,
  RoamingHop,
} from '@/types/pcap';

/** 伪 AP 判定阈值：≥ 该分数才进入 rogueAlerts */
export const ROGUE_SCORE_THRESHOLD = 40;

/** 本地管理地址：首字节 bit1 = 1。AP 的 BSSID 理论上必须是全局唯一地址，本地管理位置位几乎都是软件/Virtual BSS */
export function isLocalAdminMac(mac?: string): boolean {
  if (!mac || mac.length < 2) return false;
  const first = parseInt(mac.slice(0, 2), 16);
  return Number.isFinite(first) && (first & 0x02) === 2;
}

/** 是否为组播/广播 MAC（首字节最低位 = 1） */
function isGroupMac(mac?: string): boolean {
  if (!mac) return false;
  const first = parseInt(mac.slice(0, 2), 16);
  return Number.isFinite(first) && (first & 0x01) === 1;
}

interface BssAcc {
  bssid: string;
  ssid?: string;
  hiddenSsid: boolean;
  channel?: number;
  band?: '2.4G' | '5G' | '6G';
  freqMHz?: number;
  beaconIntervalTu?: number;
  security?: BssEntry['security'];
  ciphers: string[];
  akms: string[];
  pmfCapable: boolean;
  pmfRequired: boolean;
  firstMs: number;
  lastMs: number;
  beacons: number;
  probeResponses: number;
  frames: number;
  rssiSum: number;
  rssiCount: number;
  rssiMin?: number;
  rssiMax?: number;
  /** 该 BSS 应答过的 STA（Probe Response 的 addr1、Assoc/Auth 的 staMac） */
  clients: Set<string>;
  seqRegressions: number;
  tsfRegressions: number;
  lastSeq?: number;
  lastTsf?: number;
  /** 出现过的加密体制（用于识别「同名 SSID 但加密降级」） */
  seenSecurity: Set<string>;
}

function bandOf(f: PcapFrame): '2.4G' | '5G' | '6G' | undefined {
  if (f.band) return f.band;
  const mhz = f.channelFreqMHz;
  if (!mhz) return undefined;
  if (mhz < 3000) return '2.4G';
  if (mhz < 5925) return '5G';
  return '6G';
}

function pushUnique(list: string[], value?: string): void {
  if (value && !list.includes(value)) list.push(value);
}

/**
 * 主入口：只用管理帧（Beacon / Probe Response / Probe Request / Auth / Assoc）构建设备与 BSS 画像。
 * 刻意不依赖 flows：车站、商场这类高密度抓包几乎只有管理帧，此前「按 STA↔AP 建流」的口径
 * 会让整份抓包显示 0 流、0 异常，BSS 扫描视图的意义就是把这类抓包也讲清楚。
 */
export function analyzeBss(frames: PcapFrame[]): BssScanResult {
  const map = new Map<string, BssAcc>();
  /** STA → 出现过的 BSSID 集合（漫游轨迹与设备去重共用） */
  const staBss = new Map<string, Array<{ bssid: string; atMs: number }>>();
  const staFrames = new Map<string, { frames: number; firstMs: number; lastMs: number; ssids: Set<string>; bssids: Set<string> }>();
  let dataFrames = 0;

  const accOf = (bssid: string, f: PcapFrame): BssAcc => {
    let a = map.get(bssid);
    if (!a) {
      a = {
        bssid,
        hiddenSsid: false,
        ciphers: [],
        akms: [],
        pmfCapable: false,
        pmfRequired: false,
        firstMs: f.tsMs,
        lastMs: f.tsMs,
        beacons: 0,
        probeResponses: 0,
        frames: 0,
        rssiSum: 0,
        rssiCount: 0,
        clients: new Set(),
        seqRegressions: 0,
        tsfRegressions: 0,
        seenSecurity: new Set(),
      };
      map.set(bssid, a);
    }
    a.firstMs = Math.min(a.firstMs, f.tsMs);
    a.lastMs = Math.max(a.lastMs, f.tsMs);
    return a;
  };

  const noteSta = (mac: string, f: PcapFrame, ssid?: string) => {
    if (!mac || isGroupMac(mac)) return;
    let s = staFrames.get(mac);
    if (!s) {
      s = { frames: 0, firstMs: f.tsMs, lastMs: f.tsMs, ssids: new Set(), bssids: new Set() };
      staFrames.set(mac, s);
    }
    s.frames++;
    s.firstMs = Math.min(s.firstMs, f.tsMs);
    s.lastMs = Math.max(s.lastMs, f.tsMs);
    if (ssid) s.ssids.add(ssid);
    if (f.apMac) s.bssids.add(f.apMac);
  };

  for (const f of frames) {
    if (f.fcType === 2) { dataFrames++; continue; }
    if (f.fcType !== 0) continue;

    const isBeacon = f.subtype === 8;
    const isProbeResp = f.subtype === 5;
    const isProbeReq = f.subtype === 4;
    const bssid = f.apMac;
    if (!bssid || isGroupMac(bssid)) continue;

    // Probe Request 是 STA 单方面广播，BSSID 常为广播地址：只用于设备画像
    if (isProbeReq) {
      noteSta(f.addr2 ?? '', f, f.ssid);
      continue;
    }

    const a = accOf(bssid, f);
    a.frames++;
    if (isBeacon) a.beacons++;
    if (isProbeResp) a.probeResponses++;
    if (f.ssid && !a.ssid) a.ssid = f.ssid;
    if (f.hiddenSsid) a.hiddenSsid = true;
    if (f.channel !== undefined) a.channel = f.channel;
    const bd = bandOf(f);
    if (bd) a.band = bd;
    if (f.channelFreqMHz) a.freqMHz = f.channelFreqMHz;
    if (f.beaconIntervalTu !== undefined) a.beaconIntervalTu = f.beaconIntervalTu;
    if (f.security) {
      a.security = a.security ?? f.security;
      a.seenSecurity.add(f.security);
    }
    (f.rsnCiphers ?? []).forEach((c) => pushUnique(a.ciphers, c));
    (f.rsnAkms ?? []).forEach((k) => pushUnique(a.akms, k));
    if (f.pmfRequired) a.pmfRequired = true;
    else if (f.pmfCapable) a.pmfCapable = true;
    if (f.signalDbmHint !== undefined && f.signalDbmHint < 0) {
      a.rssiSum += f.signalDbmHint;
      a.rssiCount++;
      a.rssiMin = a.rssiMin === undefined ? f.signalDbmHint : Math.min(a.rssiMin, f.signalDbmHint);
      a.rssiMax = a.rssiMax === undefined ? f.signalDbmHint : Math.max(a.rssiMax, f.signalDbmHint);
    }
    // 序列号 / TSF 倒退：正常 AP 的 12 位序号按模 4096 递增、TSF 只增不减
    if (f.seq !== undefined) {
      if (a.lastSeq !== undefined) {
        const delta = (f.seq - a.lastSeq + 4096) % 4096;
        // 出现明显倒退（模值落在后半圈）说明序号不是连续递增的
        if (delta > 2048) a.seqRegressions++;
      }
      a.lastSeq = f.seq;
    }
    if (f.tsfLo !== undefined) {
      if (a.lastTsf !== undefined && f.tsfLo < a.lastTsf) a.tsfRegressions++;
      a.lastTsf = f.tsfLo;
    }
    // Probe Response 的 addr1 是被应答的 STA
    if (isProbeResp && f.addr1 && !isGroupMac(f.addr1)) {
      a.clients.add(f.addr1);
      noteSta(f.addr1, f, a.ssid);
      const hist = staBss.get(f.addr1) ?? [];
      hist.push({ bssid, atMs: f.tsMs });
      staBss.set(f.addr1, hist);
    }
    // Auth / Assoc 帧直接带 STA 归属
    if (f.subtype === 11 || f.subtype === 0 || f.subtype === 2) {
      if (f.staMac && !isGroupMac(f.staMac)) {
        a.clients.add(f.staMac);
        noteSta(f.staMac, f, a.ssid);
        const hist = staBss.get(f.staMac) ?? [];
        hist.push({ bssid, atMs: f.tsMs });
        staBss.set(f.staMac, hist);
      }
    }
  }

  const bss: BssEntry[] = [...map.values()].map((a) => ({
    bssid: a.bssid,
    ssid: a.ssid,
    hiddenSsid: a.hiddenSsid || !a.ssid,
    channel: a.channel,
    band: a.band,
    freqMHz: a.freqMHz,
    beaconIntervalTu: a.beaconIntervalTu,
    security: a.security ?? 'unknown',
    ciphers: a.ciphers,
    akms: a.akms,
    pmfCapable: a.pmfCapable,
    pmfRequired: a.pmfRequired,
    localAdminBssid: isLocalAdminMac(a.bssid),
    firstMs: a.firstMs,
    lastMs: a.lastMs,
    beacons: a.beacons,
    probeResponses: a.probeResponses,
    clients: a.clients.size,
    frames: a.frames,
    rssiAvg: a.rssiCount ? Math.round(a.rssiSum / a.rssiCount) : undefined,
    rssiMin: a.rssiMin,
    rssiMax: a.rssiMax,
    seqRegressions: a.seqRegressions,
    tsfRegressions: a.tsfRegressions,
    rogueScore: 0,
    rogueReasons: [],
  }));

  scoreRogue(bss);

  // ---- 设备去重：BSSID 与 STA 各自成行，随机化 MAC（本地管理位）单独标出 ----
  const devices: DeviceEntry[] = [];
  for (const e of bss) {
    devices.push({
      mac: e.bssid,
      kind: 'ap',
      randomized: false,
      frames: e.frames,
      ssids: e.ssid ? [e.ssid] : [],
      bssids: [e.bssid],
      firstMs: e.firstMs,
      lastMs: e.lastMs,
    });
  }
  for (const [mac, s] of staFrames) {
    devices.push({
      mac,
      kind: 'sta',
      randomized: isLocalAdminMac(mac),
      frames: s.frames,
      ssids: [...s.ssids],
      bssids: [...s.bssids],
      firstMs: s.firstMs,
      lastMs: s.lastMs,
    });
  }
  devices.sort((x, y) => y.frames - x.frames);

  // ---- 漫游轨迹：同一 STA 连续出现在两个 BSSID 上，且时间递增 ----
  const ssidOf = new Map(bss.map((b) => [b.bssid, b.ssid]));
  const roamings: RoamingHop[] = [];
  for (const [staMac, hist] of staBss) {
    const sorted = hist.slice().sort((x, y) => x.atMs - y.atMs);
    for (let i = 1; i < sorted.length; i++) {
      const prev = sorted[i - 1];
      const cur = sorted[i];
      if (prev.bssid === cur.bssid) continue;
      roamings.push({
        staMac,
        fromBssid: prev.bssid,
        toBssid: cur.bssid,
        fromSsid: ssidOf.get(prev.bssid),
        toSsid: ssidOf.get(cur.bssid),
        atMs: cur.atMs,
        gapMs: Math.max(0, cur.atMs - prev.atMs),
      });
    }
  }
  roamings.sort((x, y) => x.atMs - y.atMs);

  const rogueAlerts = bss.filter((b) => b.rogueScore >= ROGUE_SCORE_THRESHOLD).sort((x, y) => y.rogueScore - x.rogueScore);

  return {
    bss: bss.sort((x, y) => y.frames - x.frames),
    devices,
    roamings: roamings.slice(0, 500),
    uniqueDevices: devices.length,
    uniqueStations: devices.filter((d) => d.kind === 'sta').length,
    randomizedStations: devices.filter((d) => d.kind === 'sta' && d.randomized).length,
    hiddenBss: bss.filter((b) => b.hiddenSsid).length,
    rogueAlerts,
    mgmtOnly: dataFrames === 0,
  };
}

/**
 * Evil Twin / 伪 AP 打分（每一分都必须有可核对的证据，原因写进 rogueReasons）：
 *  - 本地管理位 BSSID：+30（正规 AP 出厂 BSSID 是全局唯一地址）
 *  - 同 SSID 且该 SSID 被多个 OUI 广播：+25（同名不同厂商，典型克隆）
 *  - 加密降级：同 SSID 的其他 BSS 用 WPA2/WPA3，本 BSS 却是开放/WEP：+35
 *  - 序列号倒退占比高：+20（软件伪造的信标不会维护单调序号）
 *  - TSF 倒退：+15（硬件计时器不可能倒退）
 *  - 信标间隔非规范值（非 100 TU 附近且不在 20..1000 内）：+10
 *  - 信道与同 SSID 其他 BSS 明显不同：+5
 */
function scoreRogue(list: BssEntry[]): void {
  const bySsid = new Map<string, BssEntry[]>();
  for (const b of list) {
    if (!b.ssid || b.hiddenSsid) continue;
    const arr = bySsid.get(b.ssid) ?? [];
    arr.push(b);
    bySsid.set(b.ssid, arr);
  }
  const isStrong = (b: BssEntry) => b.security === 'wpa2' || b.security === 'wpa3' || b.security === 'wpa2-wpa3' || b.security === 'owe';
  const isWeak = (b: BssEntry) => b.security === 'open' || b.security === 'wep';

  for (const b of list) {
    let score = 0;
    const reasons: string[] = [];

    if (b.localAdminBssid) {
      score += 30;
      reasons.push('BSSID 为本地管理地址（首字节 bit1 置位），正规 AP 出厂地址不会置位');
    }

    const siblings = (bySsid.get(b.ssid ?? '') ?? []).filter((x) => x.bssid !== b.bssid);
    if (siblings.length) {
      const ouis = new Set([b.bssid, ...siblings.map((x) => x.bssid)].map((m) => m.slice(0, 8)));
      if (ouis.size > 1) {
        score += 25;
        reasons.push(`同名 SSID「${b.ssid}」由 ${ouis.size} 个不同 OUI 广播，存在克隆 AP`);
      }
      const stronger = siblings.filter(isStrong);
      if (isWeak(b) && stronger.length) {
        score += 35;
        reasons.push(`同 SSID 其他 BSS 使用 ${stronger[0].security}，本 BSS 却为 ${b.security}（加密降级）`);
      }
      const otherCh = siblings.map((x) => x.channel).filter((c): c is number => c !== undefined);
      if (b.channel !== undefined && otherCh.length && !otherCh.includes(b.channel)) {
        const diff = Math.min(...otherCh.map((c) => Math.abs(c - b.channel!)));
        if (diff > 4) {
          score += 5;
          reasons.push(`信道 ${b.channel} 与同 SSID 其他 BSS（${otherCh.join('/')}）相差 ${diff} 个信道号`);
        }
      }
    }

    if (b.frames >= 5 && b.seqRegressions >= 3) {
      score += 20;
      reasons.push(`序列号倒退 ${b.seqRegressions} 次（正常 AP 的 12 位序号单调递增）`);
    }
    if (b.tsfRegressions >= 2) {
      score += 15;
      reasons.push(`TSF 计时器倒退 ${b.tsfRegressions} 次（硬件时钟只增不减）`);
    }
    if (b.beaconIntervalTu !== undefined && (b.beaconIntervalTu < 20 || b.beaconIntervalTu > 1000)) {
      score += 10;
      reasons.push(`信标间隔 ${b.beaconIntervalTu} TU 超出常规范围（20–1000）`);
    }

    b.rogueScore = Math.min(100, score);
    b.rogueReasons = reasons;
  }
}

/**
 * 把判定结果写成帧级异常标签，锚定到该 BSS 的第一帧 Beacon/Probe Response 上。
 * 与 contention-anomaly 同一套路：AP 级结论折算成单帧标签，异常表/批量导出/CSV 自动包含，
 * 不需要在 UI 里另建一条与帧脱钩的告警通道。
 */
export function annotateRogueAp(frames: PcapFrame[]): BssEntry[] {
  const res = analyzeBss(frames);
  const anchor = new Map<string, PcapFrame>();
  for (const f of frames) {
    if (f.fcType !== 0) continue;
    if (f.subtype !== 8 && f.subtype !== 5) continue;
    const bssid = f.apMac;
    if (!bssid) continue;
    const prev = anchor.get(bssid);
    if (!prev || f.index < prev.index) anchor.set(bssid, f);
  }
  for (const b of res.rogueAlerts) {
    const f = anchor.get(b.bssid);
    if (!f) continue;
    if (!f.status.includes('rogue-ap')) f.status.push('rogue-ap');
  }
  return res.rogueAlerts;
}
