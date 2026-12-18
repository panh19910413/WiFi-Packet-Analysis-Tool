// ============ 分析会话全局状态（Context + reducer）============
import { createContext, useContext, useEffect, useMemo, useReducer, type ReactNode } from 'react';
import type { AnalysisSummary, PcapFrame, AnomalyPoint, DecryptionState, HandshakeRecord, KeyInput, ApUtilization, StaApFlow, TargetGroup, StreamPattern, StreamEvent } from '@/types/pcap';
import { parsePcap, getFrameBytes } from './pcap-parser';
import { detectAnomalies, detectAnomaliesAsync } from './diagnostics';
import { analyzePcapAsync } from './analyze-worker';
import { buildSubPcapFromSegments } from './pcap-export';
import { outputArtifact } from './output-store';
import { buildSamplePcap } from './sample-data';
import { DEMO_SCENARIOS, buildDemoPcap } from './demo-library';
import { extractHandshakes, extractHandshakesAsync, makeFrameReader } from './eapol-extract';
import { derivePmk, derivePtk, verifyEapolMic, computePmkid, hexToBytes, bytesToHex, macToBytes } from './wpa-crypto';
import { cacheTemporalKey, ccmpDecryptFrames, ccmpDecryptFramesAsync, ccmpDecryptFramesViaReader, clearTkCache } from './ccmp-run';
import { analyzeApUtilization } from './ap-utilization';
import { scanPcapIndex, makeAsyncFrameReader, readRawRange, STREAM_THRESHOLD, type FsaFileHandle } from './pcap-index';
import { loadBackupDir } from './backup-store';
import { makeGiantPcapHandle } from './giant-pcap-synth';
import { detectTargetGroups, pinTargetGroup } from './target-group';
import { detectStreamPatterns } from './stream-pattern';
import { buildEvents } from './event-engine';
import { attributeEvents } from './event-attribution';
import { loadPcapFolder, makeMultiFileReader, type SourceFile } from './multi-file';

export interface AppState {
  summary: AnalysisSummary | null;
  frames: PcapFrame[];
  byIdx: Map<number, PcapFrame>;
  source: ArrayBuffer | null;
  /** 流式模式下的文件句柄（source 为 null 时生效） */
  fileHandle: FsaFileHandle | null;
  /** 多文件会话的源文件清单（单文件/流式会话为空数组） */
  sourceFiles: SourceFile[];
  selectedFlowId: string | null;
  selectedAnomalyId: string | null;
  /** 检查器上下文帧表中被点选的帧序号（用于高亮定位） */
  selectedFrameIndex: number | null;
  parsing: boolean;
  parseError: string | null;
  decryption: DecryptionState;
  utilization: ApUtilization[];
  /** P0-1 目标组候选（按置信度降序） */
  targetGroups: TargetGroup[];
  /** 当前锁定的目标组 id（null = 未锁定，全量分析） */
  activeGroupId: string | null;
  /** P0-2 周期流识别结果 */
  patterns: StreamPattern[];
  /** P0-4 事件状态机结果 */
  events: StreamEvent[];
}

const emptyDec: DecryptionState = { handshakes: [], keys: [], installed: [], decryptedCount: 0, encryptedTotal: 0 };

// 分片解密续跑调度：由 Provider 注入 dispatch，reducer 保持纯函数
let decryptPump: ((a: Action) => void) | null = null;
export function setDecryptPump(d: ((a: Action) => void) | null) { decryptPump = null; decryptPump = d; }
// 流式解密批次互斥标志（异步读盘期间不重复起批）
let decryptRunning = false;

type Action =
  | { type: 'PARSE_START' }
  | { type: 'PARSE_DONE'; summary: AnalysisSummary; frames: PcapFrame[]; source: ArrayBuffer; fileHandle?: null }
  | { type: 'PARSE_DONE_STREAM'; summary: AnalysisSummary; frames: PcapFrame[]; fileHandle: FsaFileHandle }
  | { type: 'PARSE_DONE_MULTI'; summary: AnalysisSummary; frames: PcapFrame[]; sourceFiles: SourceFile[] }
  | { type: 'PARSE_ERROR'; message: string }
  | { type: 'DISMISS_PARSE_ERROR' }
  | { type: 'SELECT_FLOW'; id: string | null }
  | { type: 'SELECT_ANOMALY'; id: string | null }
  | { type: 'SELECT_FRAME'; index: number | null }
  | { type: 'MERGE_ANOMALIES'; anomalies: AnomalyPoint[] }
  | { type: 'ADD_KEY'; key: KeyInput }
  | { type: 'REMOVE_KEY'; index: number }
  | { type: 'MERGE_HANDSHAKES'; extra: HandshakeRecord[] }
  | { type: 'DECRYPT_CONTINUE' }
  | { type: 'MERGE_DECRYPTED'; added: number; done: number }
  | { type: 'APPLY_KEYS_STREAM'; installed: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }>; lastError?: string }
  | { type: 'SELECT_GROUP'; id: string | null }
  | { type: 'PIN_GROUP'; bssid: string }
  | { type: 'MERGE_EVENTS'; events: StreamEvent[] };

/**
 * 解析完成后默认选中哪条流：优先异常最多的那条。
 * 直接取 flows[0] 会让演示场景/真实抓包默认停在「异常 0 条」的流上，
 * 顶栏明明写着有异常、中间却显示「未发现异常点」。
 */
function pickDefaultFlow(flows: { id: string }[], anomalies: { flowId: string }[]): string | null {
  if (!flows.length) return null;
  const cnt = new Map<string, number>();
  for (const x of anomalies) cnt.set(x.flowId, (cnt.get(x.flowId) ?? 0) + 1);
  let best = flows[0].id;
  let bestN = cnt.get(best) ?? 0;
  for (const f of flows) {
    const n = cnt.get(f.id) ?? 0;
    if (n > bestN) { bestN = n; best = f.id; }
  }
  return best;
}

function reducer(s: AppState, a: Action): AppState {
  switch (a.type) {
    case 'PARSE_START': return { ...s, parsing: true, parseError: null };
    case 'PARSE_DONE':
    case 'PARSE_DONE_STREAM':
    case 'PARSE_DONE_MULTI': {
      const byIdx = new Map(a.frames.map((f) => [f.index, f]));
      clearTkCache();
      const ns: AppState = {
        ...s, parsing: false, summary: a.summary, frames: a.frames, byIdx,
        source: a.type === 'PARSE_DONE' ? a.source : null,
        fileHandle: a.type === 'PARSE_DONE_STREAM' ? a.fileHandle : null,
        sourceFiles: a.type === 'PARSE_DONE_MULTI' ? a.sourceFiles : [],
        selectedFlowId: pickDefaultFlow(a.summary.flows, a.summary.anomalies), selectedAnomalyId: null, selectedFrameIndex: null,
        decryption: { ...emptyDec }, utilization: analyzeApUtilization(a.frames),
        targetGroups: [], activeGroupId: null, patterns: [], events: [],
      };
      if (a.type === 'PARSE_DONE_STREAM') return withDerivedStream(ns);
      if (a.type === 'PARSE_DONE_MULTI') return withDerivedMulti(ns);
      return withDerived(ns);
    }
    case 'PARSE_ERROR': return { ...s, parsing: false, parseError: a.message };
    case 'DISMISS_PARSE_ERROR': return { ...s, parseError: null };
    case 'SELECT_FLOW': return { ...s, selectedFlowId: a.id };
    case 'SELECT_ANOMALY': return { ...s, selectedAnomalyId: a.id, selectedFrameIndex: null };
    case 'SELECT_FRAME': return { ...s, selectedFrameIndex: a.index };
    case 'SELECT_GROUP': return { ...s, activeGroupId: a.id };
    case 'PIN_GROUP': return { ...s, targetGroups: pinTargetGroup(s.targetGroups, a.bssid), activeGroupId: `tg_${a.bssid.replace(/:/g, '')}` };
    case 'MERGE_EVENTS': return { ...s, events: a.events };
    case 'MERGE_ANOMALIES': {
      // 流式补检回写：替换 anomalies 并同步各流异常计数
      if (!s.summary) return s;
      const counts = new Map<string, number>();
      for (const ap of a.anomalies) counts.set(ap.flowId, (counts.get(ap.flowId) ?? 0) + 1);
      const flows = s.summary.flows.map((fl) => ({ ...fl, anomalyCount: counts.get(fl.id) ?? 0 }));
      // 异常点变化后事件状态机需重算（归属/归因依赖最新的流与利用率）
      const next: AppState = { ...s, summary: { ...s.summary, anomalies: a.anomalies, flows } };
      return { ...next, events: withEvents(next, a.anomalies) };
    }
    case 'MERGE_HANDSHAKES': {
      const merged = mergeHs(s.decryption.handshakes, a.extra);
      // 流式模式：握手合并后把暂存的口令全部重放一遍，触发异步 MIC 校验链路
      if (a.extra.length && s.fileHandle && !s.source) {
        let ns: AppState = { ...s, decryption: { ...s.decryption, handshakes: merged } };
        for (const k of s.decryption.keys) ns = reducer(ns, { type: 'ADD_KEY', key: k });
        return ns;
      }
      return runKeys({ ...s, decryption: { ...s.decryption, handshakes: merged } });
    }
    case 'APPLY_KEYS_STREAM': {
      // 流式 MIC 校验回写：installed 生效后启动分片解密泵
      if (!a.installed.length) {
        return { ...s, decryption: { ...s.decryption, installed: [], lastError: a.lastError } };
      }
      const pump = decryptPump;
      if (pump) queueMicrotask(() => pump({ type: 'DECRYPT_CONTINUE' }));
      return { ...s, decryption: { ...s.decryption, installed: a.installed, lastError: undefined } };
    }
    // 无源数据时仅暂存口令（例如验收 URL ?ssid=&pass= 早于 pcap 载入），PARSE_DONE 的 withDerived→runKeys 会补跑
    case 'ADD_KEY': {
      const ns = { ...s, decryption: { ...s.decryption, keys: [...s.decryption.keys, a.key], lastError: undefined } };
      return s.frames.length && (s.source || s.fileHandle || s.sourceFiles.length) ? runKeys(ns) : ns;
    }
    case 'DECRYPT_CONTINUE': {
      // 分片续跑：每拍最多解 1200 帧，直到无新增或全部完成
      if (!s.decryption.installed.length) return s;
      if (!s.source && !s.fileHandle && !s.sourceFiles.length) return s;
      const pump = decryptPump;
      if (s.fileHandle) {
        // 流式模式：帧字节按需读盘，整批完成后合并进 state（reducer 保持纯函数）
        if (decryptRunning) return s;
        decryptRunning = true;
        void ccmpDecryptFramesAsync(s.frames, makeAsyncFrameReader(s.fileHandle), s.decryption.installed, 1200)
          .then((res) => {
            decryptRunning = false;
            if (!pump || res.done >= s.decryption.encryptedTotal || res.added === 0) {
              return;
            }
            pump({ type: 'MERGE_DECRYPTED', added: res.added, done: res.done });
          })
          .catch((e) => { decryptRunning = false; console.error('[decrypt] streaming pass failed', e); });
        return s;
      }
      if (!s.source && s.sourceFiles.length) {
        // 多文件会话：字节分散在各源文件里，走同步 reader 分片解密，收敛判据与内存模式一致
        const addedMulti = ccmpDecryptFramesViaReader(s.frames, makeMultiFileReader(s.sourceFiles), s.decryption.installed, 1200);
        const totalMulti = s.frames.filter((f) => f.decrypted).length;
        if (s.summary) for (const fl of s.summary.flows) fl.decryptedFrames = fl.frames.filter((i) => s.byIdx.get(i)?.decrypted).length;
        const nextMulti = { ...s, decryption: { ...s.decryption, decryptedCount: totalMulti } };
        if (addedMulti > 0 && totalMulti < s.decryption.encryptedTotal && pump) queueMicrotask(() => pump({ type: 'DECRYPT_CONTINUE' }));
        return nextMulti;
      }
      const added = ccmpDecryptFrames(s.frames, s.source as ArrayBuffer, s.decryption.installed, 1200);
      const total = s.frames.filter((f) => f.decrypted).length;
      if (s.summary) for (const fl of s.summary.flows) fl.decryptedFrames = fl.frames.filter((i) => s.byIdx.get(i)?.decrypted).length;
      const next = { ...s, decryption: { ...s.decryption, decryptedCount: total } };
      if (added > 0 && total < s.decryption.encryptedTotal && pump) queueMicrotask(() => pump({ type: 'DECRYPT_CONTINUE' }));
      return next;
    }
    case 'MERGE_DECRYPTED': {
      // 流式解密批次回写：仅更新计数与 flow 统计（帧对象已就地标注）
      const next = { ...s, decryption: { ...s.decryption, decryptedCount: a.done } };
      if (s.summary) for (const fl of s.summary.flows) fl.decryptedFrames = fl.frames.filter((i) => s.byIdx.get(i)?.decrypted).length;
      return next;
    }
    case 'REMOVE_KEY': {
      clearTkCache();
      return runKeys({ ...s, decryption: { ...s.decryption, keys: s.decryption.keys.filter((_, i) => i !== a.index) } });
    }
  }
}

function mergeHs(base: HandshakeRecord[], extra: HandshakeRecord[]): HandshakeRecord[] {
  const m = new Map<string, HandshakeRecord>();
  for (const h of [...base, ...extra]) {
    const k = `${h.staMac}|${h.apMac}`;
    const prev = m.get(k);
    if (!prev || (h.complete && !prev.complete)) m.set(k, h);
  }
  return [...m.values()];
}

/**
 * 可解密帧总数：分片泵以它作为收敛判据，必须与 ccmp-run.isCandidate 同口径。
 * EAPOL 握手帧虽置 Protected 位，载荷却是明文 SNAP，永远解不出来；
 * 计入总数会让进度条停在「9/13」并让泵反复空转。
 */
function decryptableTotal(s: AppState): number {
  return s.frames.filter((f) => f.encrypted && !f.eapol && f.fcType === 2 && f.staMac && f.apMac).length;
}

/** 握手列表变化后重新计算加密帧总数 */
function withDerived(s: AppState): AppState {
  if (!s.summary || !s.source) return s;
  const reader = makeFrameReader(s.source);
  const hs = mergeHs(s.decryption.handshakes, extractHandshakes(s.frames, reader));
  const encryptedTotal = decryptableTotal(s);
  const base = runKeys({ ...s, decryption: { ...s.decryption, handshakes: hs, encryptedTotal } });
  return withP0Derived(base);
}

/** P0 派生：目标组候选 + 周期流识别 + 事件状态机（纯计算，不读盘） */
function withP0Derived(s: AppState): AppState {
  if (!s.summary) return s;
  const targetGroups = detectTargetGroups(s.frames, s.decryption.handshakes);
  const patterns = detectStreamPatterns(s.frames);
  const events = withEvents(s, s.summary.anomalies);
  return { ...s, targetGroups, patterns, events };
}

/**
 * 事件构建 + 归属/归因补齐。
 * 异常点标注完成后必须走这里：直接用 buildEvents 只得到类型与计数，
 * 事件表读不出「哪个 AP / 哪个 STA / 受谁影响」，也无法给出可核对证据。
 */
function withEvents(s: AppState, anomalies: AnomalyPoint[]): StreamEvent[] {
  const events = buildEvents(anomalies);
  if (!events.length) return events;
  const out = attributeEvents(events, {
    flows: s.summary?.flows ?? [],
    anomalies,
    frames: s.frames,
    byIdx: s.byIdx,
    utilization: s.utilization,
  });
  if (import.meta.env.DEV) {
    const owned = out.filter((e) => e.apMac && e.staMac).length;
    const withCause = out.filter((e) => e.attribution).length;
    const peakKinds = new Set(out.map((e) => e.peakUnit));
    console.log(`[analysis-store] 事件归属：${out.length} 个事件，AP+STA 齐全 ${owned}，有归因证据 ${withCause}，峰值口径 ${[...peakKinds].join('/')}`);
  }
  return out;
}

/** 流式模式派生：握手提取需读盘 → 异步完成后经 MERGE_HANDSHAKES 回写并触发 runKeys */
function withDerivedStream(s: AppState): AppState {
  if (!s.summary || !s.fileHandle) return s;
  const encryptedTotal = decryptableTotal(s);
  const base: AppState = { ...s, decryption: { ...s.decryption, encryptedTotal } };
  const handle = s.fileHandle;
  void extractHandshakesAsync(s.frames, makeAsyncFrameReader(handle))
    .then((hs) => {
      decryptPump?.({ type: 'MERGE_HANDSHAKES', extra: hs });
    })
    .catch((e) => console.error('[analysis-store] stream handshake extraction failed', e));
  // 应用层异常补检：按需读盘补齐 dissect 后回写 anomalies（DNS/HTTP/TLS/RADIUS/ICMP/无响应）
  void detectStreamingAsync(s.frames, s.summary.flows, s.byIdx, handle)
    .then((anomalies) => {
      if (anomalies.length) decryptPump?.({ type: 'MERGE_ANOMALIES', anomalies });
    })
    .catch((e) => console.error('[analysis-store] stream anomaly detection failed', e));
  return withP0Derived(base);
}

/** 多文件会话派生：字节分散在各源文件里，握手提取走同步读取器（按 sourceFileId 路由） */
function withDerivedMulti(s: AppState): AppState {
  if (!s.summary || !s.sourceFiles.length) return s;
  const reader = makeMultiFileReader(s.sourceFiles);
  const hs = mergeHs(s.decryption.handshakes, extractHandshakes(s.frames, reader));
  const encryptedTotal = decryptableTotal(s);
  const base = runKeys({ ...s, decryption: { ...s.decryption, handshakes: hs, encryptedTotal } });
  return withP0Derived(base);
}

/** 用每个 passphrase/pmk × 每个完整握手派生 PTK 校验 MIC；成功则缓存 TK 并批量解密 */
function runKeys(s: AppState): AppState {
  if ((!s.source && !s.fileHandle && !s.sourceFiles.length) || !s.frames.length) return s;
  // 流式模式：MIC 校验需读盘 → 异步完成后经 APPLY_KEYS_STREAM 回写
  if (s.fileHandle && !s.source) {
    const handle = s.fileHandle;
    void runKeysStream(s, makeAsyncFrameReader(handle))
      .then((r) => decryptPump?.({ type: 'APPLY_KEYS_STREAM', installed: r.installed, lastError: r.lastError }))
      .catch((e) => console.error('[analysis-store] runKeysStream failed', e));
    return s;
  }
  const pairs: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }> = [];
  let lastErr: string | undefined;
  for (const key of s.decryption.keys) {
    for (const hs of s.decryption.handshakes) {
      if (!hs.anonce || !hs.snonce || !hs.mic) continue;
      let pmk: Uint8Array;
      try {
        if (key.kind === 'passphrase') {
          if (!key.ssid) { lastErr = `口令密钥缺少 SSID 名称`; continue; }
          pmk = derivePmk(key.value, key.ssid);
        } else {
          pmk = hexToBytes(key.value);
          if (pmk.length !== 32) { lastErr = 'PMK 需为 64 位十六进制字符（32 字节）'; continue; }
        }
      } catch (e) { lastErr = e instanceof Error ? e.message : String(e); continue; }
      const ptk = derivePtk(pmk, macToBytes(hs.apMac), macToBytes(hs.staMac), hexToBytes(hs.anonce), hexToBytes(hs.snonce));
      const f = s.frames.find((x) => x.index === hs.msg2Frame);
      if (!f) continue;
      const body = s.source ? eapolBodyOf(s.source, f) : eapolBodyOfMulti(s.sourceFiles, f);
      if (!body) continue;
      if (verifyEapolMic(ptk.subarray(0, 16), body)) {
        if (hs.msg1Frame) hs.pmkid = bytesToHex(computePmkid(pmk, macToBytes(hs.apMac), macToBytes(hs.staMac)));
        cacheTemporalKey(hs.staMac, hs.apMac, pmk, hs);
        if (!pairs.some((p) => p.staMac === hs.staMac && p.apMac === hs.apMac)) {
          pairs.push({ staMac: hs.staMac, apMac: hs.apMac, via: key.kind, micOk: true });
        }
      }
    }
  }
  // 清空旧解密标记后重新解密（首轮同步解前 800 帧保证即时反馈，其余分片续跑）
  for (const f of s.frames) { if (f.encrypted) { f.decrypted = false; f.decSummary = undefined; f.decHex = undefined; f.decAscii = undefined; } }
  const firstPass = 0; // 首轮不阻塞：统一交给 DECRYPT_CONTINUE 分片泵
  let decryptedCount = firstPass;
  const pump = decryptPump;
  if (pairs.length && pump) queueMicrotask(() => pump({ type: 'DECRYPT_CONTINUE' }));
  if (s.summary) {
    for (const fl of s.summary.flows) {
      fl.decryptedFrames = fl.frames.filter((i) => s.byIdx.get(i)?.decrypted).length;
    }
  }
  const err = pairs.length ? undefined : lastErr ?? (s.decryption.keys.length ? 'MIC 校验未通过：口令/PMK 不匹配，或抓包缺少完整四次握手（msg1+msg2）' : undefined);
  return { ...s, decryption: { ...s.decryption, installed: pairs, decryptedCount, lastError: err } };
}

/** 流式模式密钥校验：逐 key×hs 按需读 msg2 帧字节做 MIC 校验（与同步 runKeys 同口径） */
async function runKeysStream(
  s: AppState,
  readFrame: (f: PcapFrame) => Promise<Uint8Array | null>,
): Promise<{ installed: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }>; lastError?: string }> {
  const pairs: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }> = [];
  let lastErr: string | undefined;
  for (const key of s.decryption.keys) {
    for (const hs of s.decryption.handshakes) {
      if (!hs.anonce || !hs.snonce || !hs.mic) continue;
      let pmk: Uint8Array;
      try {
        if (key.kind === 'passphrase') {
          if (!key.ssid) { lastErr = `口令密钥缺少 SSID 名称`; continue; }
          pmk = derivePmk(key.value, key.ssid);
        } else {
          pmk = hexToBytes(key.value);
          if (pmk.length !== 32) { lastErr = 'PMK 需为 64 位十六进制字符（32 字节）'; continue; }
        }
      } catch (e) { lastErr = e instanceof Error ? e.message : String(e); continue; }
      const ptk = derivePtk(pmk, macToBytes(hs.apMac), macToBytes(hs.staMac), hexToBytes(hs.anonce), hexToBytes(hs.snonce));
      const f = s.frames.find((x) => x.index === hs.msg2Frame);
      if (!f) continue;
      const body = await eapolBodyOfAsync(readFrame, f);
      if (!body) continue;
      if (verifyEapolMic(ptk.subarray(0, 16), body)) {
        cacheTemporalKey(hs.staMac, hs.apMac, pmk, hs);
        if (!pairs.some((p) => p.staMac === hs.staMac && p.apMac === hs.apMac)) {
          pairs.push({ staMac: hs.staMac, apMac: hs.apMac, via: key.kind, micOk: true });
        }
      }
    }
  }
  const err = pairs.length ? undefined : lastErr ?? (s.decryption.keys.length ? 'MIC 校验未通过：口令/PMK 不匹配，或抓包缺少完整四次握手（msg1+msg2）' : undefined);
  return { installed: pairs, lastError: err };
}

/** 流式模式 EAPOL body：按需读盘取帧字节后走同口径切片 */
async function eapolBodyOfAsync(readFrame: (f: PcapFrame) => Promise<Uint8Array | null>, f: PcapFrame): Promise<Uint8Array | null> {
  const bytes = await readFrame(f);
  if (!bytes) return null;
  const off = findEapolOff(bytes, f.linktype);
  if (off < 0) return null;
  const blen = (bytes[off + 2] << 8) | bytes[off + 3];
  const start = off + 4;
  const end = Math.min(bytes.length, start + (blen > 0 ? blen : 124));
  return bytes.subarray(start, end);
}

function eapolBodyOf(source: ArrayBuffer, f: PcapFrame): Uint8Array | null {
  const bytes = getFrameBytes(source, f);
  if (!bytes) return null;
  return eapolBodyFromBytes(bytes, f);
}

/** 多文件会话：按 sourceFileId 路由到对应源文件取帧字节 */
function eapolBodyOfMulti(files: SourceFile[], f: PcapFrame): Uint8Array | null {
  const bytes = makeMultiFileReader(files)(f);
  if (!bytes) return null;
  return eapolBodyFromBytes(bytes, f);
}

function eapolBodyFromBytes(bytes: Uint8Array, f: PcapFrame): Uint8Array | null {
  const off = findEapolOff(bytes, f.linktype);
  if (off < 0) return null;
  // off = SNAP 起点（hdr+8）；EAPOL 头占 4B，key descriptor body 从 off+12 起、长度以 EAPOL bodyLength 为准，与合成侧口径一致
  const blen = (bytes[off + 2] << 8) | bytes[off + 3];
  const start = off + 4;
  const end = Math.min(bytes.length, start + (blen > 0 ? blen : 124));
  return bytes.subarray(start, end);
}

function findEapolOff(d: Uint8Array, lt: number): number {
  if (lt === 1) return ((d[12] << 8) | d[13]) === 0x888e ? 14 + 8 : -1;
  if (d.length < 24) return -1;
  const fc = d[0] | (d[1] << 8);
  const hdr = (fc & 0x0100) && (fc & 0x0200) ? 30 : 24;
  if (d.length < hdr + 10) return -1;
  if (d[hdr] === 0xaa && d[hdr + 1] === 0xaa && ((d[hdr + 6] << 8) | d[hdr + 7]) === 0x888e) return hdr + 8;
  return -1;
}

const Ctx = createContext<{ state: AppState; dispatch: (a: Action) => void } | null>(null);

export function AnalysisProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, {
    summary: null, frames: [], byIdx: new Map(), source: null, fileHandle: null, sourceFiles: [],
    selectedFlowId: null, selectedAnomalyId: null, selectedFrameIndex: null, parsing: false, parseError: null,
    decryption: emptyDec, utilization: [], targetGroups: [], activeGroupId: null, patterns: [], events: [],
  });
  useEffect(() => { setDecryptPump(dispatch); return () => setDecryptPump(null); }, [dispatch]);
  // 启动时恢复上次配置的结果输出目录（句柄存 IndexedDB，写入前再确认权限）
  useEffect(() => { void loadBackupDir(); }, []);
  const value = useMemo(() => ({ state, dispatch }), [state]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAnalysis() {
  const v = useContext(Ctx);
  if (!v) throw new Error('useAnalysis must be inside AnalysisProvider');
  return v;
}

/** 统一载入入口：Worker 解析（大文件不阻塞主线程），完成后一次性派发结果 */
async function runAnalyze(buf: ArrayBuffer, name: string, dispatch: (a: Action) => void, selAnomalyId?: string) {
  const t0 = performance.now();
  const summary = await analyzePcapAsync(buf, name, buf.byteLength);
  dispatch({ type: 'PARSE_DONE', summary, frames: summary.frames, source: buf });
  if (selAnomalyId && summary.anomalies.some((a) => a.id === selAnomalyId)) {
    dispatch({ type: 'SELECT_ANOMALY', id: selAnomalyId });
  }
}

/** 流式模式摘要：帧索引已在磁盘扫描阶段解码，无需再过 Worker；flows/anomalies 与 analyzePcap 同口径复刻 */
function buildStreamSummary(frames: PcapFrame[], linktype: number, fileName: string, fileSize: number, scanWarnings: string[]): AnalysisSummary {
  const t0 = performance.now();
  const flowMap = new Map<string, number[]>();
  for (const f of frames) {
    if (!f.staMac || !f.apMac) continue;
    if (f.fcType === 0 && f.subtype !== 8 && f.subtype !== 12 && f.subtype !== 11) continue;
    const key = `${f.staMac}>${f.apMac}`;
    if (!flowMap.has(key)) flowMap.set(key, []);
    flowMap.get(key)!.push(f.index);
  }
  const byIdx = new Map(frames.map((f) => [f.index, f]));
  // 与 analyzePcap 同口径：Beacon/Probe Response 的 SSID 按 BSSID 索引，回填给该 AP 下的数据流
  const bssidSsid = new Map<string, string>();
  for (const f of frames) {
    if (f.ssid && f.apMac && !bssidSsid.has(f.apMac)) bssidSsid.set(f.apMac, f.ssid);
  }
  const flows = [];
  for (const [key, idxs] of flowMap) {
    if (idxs.length < 3) continue;
    const [staMac, apMac] = key.split('>');
    let up = 0, down = 0, bUp = 0, bDown = 0, retrans = 0, anom = 0;
    let sigSum = 0, sigN = 0;
    let ssid: string | undefined;
    const svcCount = new Map<string, number>();
    for (const i of idxs) {
      const f = byIdx.get(i)!;
      if (f.dir === 'ul') { up++; bUp += f.originalLen; } else if (f.dir === 'dl') { down++; bDown += f.originalLen; }
      if (f.status.includes('retransmit') || f.status.includes('retry-bit')) retrans++;
      if (f.status.length) anom++;
      if (f.ssid) ssid = f.ssid;
      if (f.signalDbmHint !== undefined) { sigSum += f.signalDbmHint; sigN++; }
      if (f.serviceHint) svcCount.set(f.serviceHint, (svcCount.get(f.serviceHint) ?? 0) + 1);
    }
    const first = byIdx.get(idxs[0])!, last = byIdx.get(idxs[idxs.length - 1])!;
    const ratio = retrans / idxs.length;
    const health = Math.max(5, Math.min(100, Math.round(100 - ratio * 300 - anom * 1.5 - (sigN && sigSum / sigN < -70 ? 15 : 0))));
    let dominant: string | undefined; let best = 0;
    for (const [sc, n] of svcCount) if (n > best) { best = n; dominant = sc; }
    flows.push({
      id: key, staMac, apMac, ssid: ssid ?? bssidSsid.get(apMac), frames: idxs,
      upFrames: up, downFrames: down, bytesUp: bUp, bytesDown: bDown,
      firstTs: first.tsMs, lastTs: last.tsMs, durationMs: last.tsMs - first.tsMs,
      retransmits: retrans, anomalyCount: anom, healthScore: health,
      dominantService: dominant,
      signalAvgDbm: sigN ? Math.round(sigSum / sigN) : undefined,
    });
  }
  flows.sort((a, b) => b.frames.length - a.frames.length);
  const anomalies = frames.length ? safeDetect(frames, flows, byIdx) : [];
  return {
    fileName, fileSize, linktype,
    captureStart: frames[0]?.tsMs ?? 0,
    captureEnd: frames[frames.length - 1]?.tsMs ?? 0,
    totalFrames: frames.length, parsedFrames: frames.length,
    frames, flows, anomalies, warnings: scanWarnings,
    skippedFrames: 0, parseErrors: [],
  };
}

function safeDetect(frames: PcapFrame[], flows: StaApFlow[], byIdx: Map<number, PcapFrame>) {
  try {
    // 流式模式无整内存 buffer：传 null → diagnostics 中依赖 dissect 的深度标注自动跳过
    return detectAnomalies(frames as never, flows, byIdx as never, null);
  } catch (e) {
    console.error('[pcap-index] anomaly detection failed', e);
    return [];
  }
}

/**
 * 流式会话的应用层异常补检：按需读盘补齐 dissect 后重跑检测，
 * 让 DNS/HTTP/TLS/RADIUS/ICMP/无响应等依赖协议树的异常在大文件下也能产出。
 */
async function detectStreamingAsync(
  frames: PcapFrame[],
  flows: StaApFlow[],
  byIdx: Map<number, PcapFrame>,
  handle: FsaFileHandle,
): Promise<AnomalyPoint[]> {
  try {
    const read = makeAsyncFrameReader(handle);
    return await detectAnomaliesAsync(
      frames as never, flows, byIdx as never,
      async (f) => (await read(f)) ?? null,
    );
  } catch (e) {
    console.error('[pcap-index] streaming anomaly detection failed', e);
    return [];
  }
}

/** 读取并解析用户文件 */
export async function parseFile(file: File, dispatch: (a: Action) => void) {
  dispatch({ type: 'PARSE_START' });
  try {
    const buf = await file.arrayBuffer();
    await runAnalyze(buf, file.name, dispatch);
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 大文件流式载入：句柄分块扫描建索引，原始字节常驻磁盘 */
export async function parseFileStreaming(handle: FsaFileHandle, name: string, size: number, dispatch: (a: Action) => void, onProgress?: (p: { bytesRead: number; totalBytes: number; frames: number }) => void, signal?: AbortSignal) {
  dispatch({ type: 'PARSE_START' });
  try {
    const r = await scanPcapIndex(handle, onProgress, signal);
    const summary = buildStreamSummary(r.frames, r.linktype, name, size, r.warnings);
    dispatch({ type: 'PARSE_DONE_STREAM', summary, frames: r.frames, fileHandle: handle });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') {
      dispatch({ type: 'PARSE_ERROR', message: '已取消扫描' });
      return;
    }
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/**
 * 载入虚拟几十 GB pcap（沙箱测试方案）：不产生任何真实磁盘文件，
 * 帧字节由 giant-pcap-synth 纯函数即时合成，走与真实大文件完全相同的流式扫描链路。
 */
export async function loadGiantVirtual(
  dispatch: (a: Action) => void,
  sizeGiB = 30,
  onProgress?: (p: { bytesRead: number; totalBytes: number; frames: number }) => void,
  signal?: AbortSignal,
) {
  const GiB = 1024 * 1024 * 1024;
  const totalSize = Math.max(1, Math.round(sizeGiB)) * GiB;
  await parseFileStreaming(makeGiantPcapHandle(totalSize), `virtual_${Math.round(sizeGiB)}gb.pcap`, totalSize, dispatch, onProgress, signal);
}

/** 载入文件夹：目录下多个 pcap 按时间线拼接成一个会话 */
export async function loadFolder(
  files: File[],
  dispatch: (a: Action) => void,
  onProgress?: (p: { done: number; total: number; name: string; frames: number }) => void,
  signal?: AbortSignal,
) {
  dispatch({ type: 'PARSE_START' });
  try {
    const { summary, sources } = await loadPcapFolder(files, onProgress, signal);
    dispatch({ type: 'PARSE_DONE_MULTI', summary, frames: summary.frames, sourceFiles: sources });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') {
      dispatch({ type: 'PARSE_ERROR', message: '已取消拼接' });
      return;
    }
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 演示数据（selAnomalyId 用于验收复现「点击异常行→检查器渲染」路径） */
export function loadDemo(dispatch: (a: Action) => void, selAnomalyId?: string) {
  dispatch({ type: 'PARSE_START' });
  runAnalyze(buildSamplePcap(), 'demo_office_5g.pcap', dispatch, selAnomalyId).catch((e) => {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  });
}

/** 导出内置典型测试 pcap（供用户体验；优先写结果输出目录） */
export function downloadDemoPcap(): void {
  const buf = buildSamplePcap();
  void outputArtifact(new Blob([buf], { type: 'application/vnd.tcpdump.pcap' }), 'packetscope_demo_office_5g.pcap', 'demo-pcap');
}

/** 载入指定典型异常场景 demo pcap 并进入分析（首次使用会增量下载该场景组 chunk；selAnomalyId 用于验收复现选中路径） */
export async function loadDemoScenario(id: string, dispatch: (a: Action) => void, selAnomalyId?: string): Promise<void> {
  const sc = DEMO_SCENARIOS.find((s) => s.id === id);
  if (!sc) return;
  dispatch({ type: 'PARSE_START' });
  try {
    const t0 = performance.now();
    const buf = await buildDemoPcap(id); // 动态 import 场景组 chunk → 按需增量下载
    if (!buf) throw new Error('未知场景 id: ' + id);
    await runAnalyze(buf, sc.fileName, dispatch, selAnomalyId);
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 导出指定典型异常场景的 pcap 文件（优先写结果输出目录，场景组 chunk 增量加载不变） */
export function downloadDemoScenarioPcap(id: string): void {
  const sc = DEMO_SCENARIOS.find((s) => s.id === id);
  if (!sc) return;
  buildDemoPcap(id).then((buf) => {
    if (!buf) return;
    void outputArtifact(new Blob([buf], { type: 'application/vnd.tcpdump.pcap' }), sc.fileName, 'demo-pcap');
  });
}

/**
 * URL 直链直接分析：供 `?pcapUrl=` 分享/验收入口复用，也方便把线上抓包地址直接灌进工作台。
 * 失败统一走 PARSE_ERROR，由 ParseErrorBanner 常驻提示，不静默失败。
 */
export async function loadPcapUrl(url: string, dispatch: (a: Action) => void) {
  try {
    const res = await fetch(url, { credentials: 'omit' });
    if (!res.ok) throw new Error(`拉取抓包失败（HTTP ${res.status}）`);
    const buf = await res.arrayBuffer();
    const raw = url.split('?')[0].split('/').filter(Boolean).pop() || 'remote_capture.pcap';
    let name = raw;
    try { name = decodeURIComponent(raw); } catch { name = raw; }
    await parseFile(new File([buf], name, { type: 'application/vnd.tcpdump.pcap' }), dispatch);
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 导入额外 EAPOL 握手 pcap：提取其握手合并进当前会话 */
export async function importEapol(file: File, dispatch: (a: Action) => void) {
  try {
    const buf = await file.arrayBuffer();
    const r = parsePcap(buf);
    const extra = extractHandshakes(r.frames, makeFrameReader(buf));
    if (!extra.length) throw new Error('该文件中未发现 EAPOL 四次握手帧');
    dispatch({ type: 'MERGE_HANDSHAKES', extra });
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

export function anomalyById(list: AnomalyPoint[], id: string | null) {
  return list.find((a) => a.id === id) ?? null;
}

/** 多文件会话的上下文导出：按源文件分组切片，再按时间线顺序拼成一个 pcap */
function buildMultiContextPcap(files: SourceFile[], linktype: number, list: PcapFrame[]): Blob | null {
  const byFile = new Map<string, PcapFrame[]>();
  for (const f of list) {
    const id = f.sourceFileId ?? '';
    if (!byFile.has(id)) byFile.set(id, []);
    byFile.get(id)!.push(f);
  }
  const blobs: Blob[] = [];
  let headerDone = false;
  for (const [id, frames] of byFile) {
    const src = files.find((x) => x.id === id);
    if (!src) continue;
    // 只让第一个分片写全局头：多次拼全局头会得到结构非法的 pcap
    blobs.push(buildSubPcapFromSegments(src.bytes, linktype, frames, 0, !headerDone));
    headerDone = true;
  }
  if (!blobs.length) return null;
  return new Blob(blobs, { type: 'application/vnd.tcpdump.pcap' });
}

/** 供 UI 懒解码协议树使用的帧原始字节读取器（source 缺失时返回 null） */
export function frameReader(source: ArrayBuffer | null) {
  return (f: PcapFrame) => (source ? getFrameBytes(source, f) : null);
}

/** 多文件会话的帧读取器：按 sourceFileId 路由到对应源文件 */
export function frameReaderMulti(files: SourceFile[]) {
  return makeMultiFileReader(files);
}

/** 流式模式异步帧读取器（供 ContextInspector 等按需读盘解码）；非流式会话返回 null */
export function frameReaderAsync(state: AppState): ((f: PcapFrame) => Promise<Uint8Array | null>) | null {
  return state.fileHandle ? makeAsyncFrameReader(state.fileHandle) : null;
}

/** 上下文窗口 → 小 pcap：内存模式直接切片；流式模式一次读盘取连续区间后按帧偏移重建 */
export async function buildContextPcap(state: AppState, list: PcapFrame[]): Promise<Blob | null> {
  if (!state.summary || !list.length) return null;
  const linktype = state.summary.linktype;
  if (state.source) return buildSubPcapFromSegments(state.source, linktype, list);
  // 多文件会话：按 sourceFileId 分组，逐文件切片后合并成一个 pcap
  if (state.sourceFiles.length) return buildMultiContextPcap(state.sourceFiles, linktype, list);
  if (!state.fileHandle) return null;
  const first = list[0];
  const last = list[list.length - 1];
  const isNg = (last as unknown as { _ngDataOff?: number })._ngDataOff !== undefined;
  const start = first.offset;
  const end = isNg
    ? last.offset + ((last as unknown as { _ngBlockLen?: number })._ngBlockLen ?? last.capturedLen + 40)
    : last.offset + 16 + last.capturedLen;
  const raw = await readRawRange(state.fileHandle, start, end);
  return buildSubPcapFromSegments(raw.buffer as ArrayBuffer, linktype, list, start);
}
