// ============ 分析会话全局状态（Context + reducer）============
import { createContext, useContext, useEffect, useMemo, useReducer, type ReactNode } from 'react';
import type { AnalysisSummary, PcapFrame, AnomalyPoint, DecryptionState, HandshakeRecord, KeyInput, ApUtilization } from '@/types/pcap';
import { parsePcap, getFrameBytes } from './pcap-parser';
import { analyzePcapAsync } from './analyze-worker';
import { downloadBlob } from './pcap-export';
import { buildSamplePcap } from './sample-data';
import { DEMO_SCENARIOS, buildDemoPcap } from './demo-library';
import { extractHandshakes, makeFrameReader } from './eapol-extract';
import { derivePmk, derivePtk, verifyEapolMic, computePmkid, hexToBytes, bytesToHex, macToBytes } from './wpa-crypto';
import { cacheTemporalKey, ccmpDecryptFrames, clearTkCache } from './ccmp-run';
import { analyzeApUtilization } from './ap-utilization';

export interface AppState {
  summary: AnalysisSummary | null;
  frames: PcapFrame[];
  byIdx: Map<number, PcapFrame>;
  source: ArrayBuffer | null;
  selectedFlowId: string | null;
  selectedAnomalyId: string | null;
  parsing: boolean;
  parseError: string | null;
  decryption: DecryptionState;
  utilization: ApUtilization[];
}

const emptyDec: DecryptionState = { handshakes: [], keys: [], installed: [], decryptedCount: 0, encryptedTotal: 0 };

// 分片解密续跑调度：由 Provider 注入 dispatch，reducer 保持纯函数
let decryptPump: ((a: Action) => void) | null = null;
export function setDecryptPump(d: ((a: Action) => void) | null) { decryptPump = d; }

type Action =
  | { type: 'PARSE_START' }
  | { type: 'PARSE_DONE'; summary: AnalysisSummary; frames: PcapFrame[]; source: ArrayBuffer }
  | { type: 'PARSE_ERROR'; message: string }
  | { type: 'SELECT_FLOW'; id: string | null }
  | { type: 'SELECT_ANOMALY'; id: string | null }
  | { type: 'ADD_KEY'; key: KeyInput }
  | { type: 'REMOVE_KEY'; index: number }
  | { type: 'MERGE_HANDSHAKES'; extra: HandshakeRecord[] }
  | { type: 'DECRYPT_CONTINUE' };

function reducer(s: AppState, a: Action): AppState {
  switch (a.type) {
    case 'PARSE_START': return { ...s, parsing: true, parseError: null };
    case 'PARSE_DONE': {
      const byIdx = new Map(a.frames.map((f) => [f.index, f]));
      clearTkCache();
      const ns: AppState = {
        ...s, parsing: false, summary: a.summary, frames: a.frames, byIdx, source: a.source,
        selectedFlowId: a.summary.flows[0]?.id ?? null, selectedAnomalyId: null,
        decryption: { ...emptyDec }, utilization: analyzeApUtilization(a.frames),
      };
      return withDerived(ns);
    }
    case 'PARSE_ERROR': return { ...s, parsing: false, parseError: a.message };
    case 'SELECT_FLOW': return { ...s, selectedFlowId: a.id };
    case 'SELECT_ANOMALY': return { ...s, selectedAnomalyId: a.id };
    case 'MERGE_HANDSHAKES': {
      const merged = mergeHs(s.decryption.handshakes, a.extra);
      return runKeys({ ...s, decryption: { ...s.decryption, handshakes: merged } });
    }
    // 无源数据时仅暂存口令（例如验收 URL ?ssid=&pass= 早于 pcap 载入），PARSE_DONE 的 withDerived→runKeys 会补跑
    case 'ADD_KEY': {
      const ns = { ...s, decryption: { ...s.decryption, keys: [...s.decryption.keys, a.key], lastError: undefined } };
      console.log('[analysis-store] ADD_KEY sourceReady =', !!(s.source && s.frames.length), 'keys =', ns.decryption.keys.length);
      return s.source && s.frames.length ? runKeys(ns) : ns;
    }
    case 'DECRYPT_CONTINUE': {
      // 分片续跑：每拍最多解 1200 帧，直到无新增或全部完成
      if (!s.source || !s.decryption.installed.length) return s;
      const added = ccmpDecryptFrames(s.frames, s.source, s.decryption.installed, 1200);
      const total = s.frames.filter((f) => f.decrypted).length;
      if (s.summary) for (const fl of s.summary.flows) fl.decryptedFrames = fl.frames.filter((i) => s.byIdx.get(i)?.decrypted).length;
      const next = { ...s, decryption: { ...s.decryption, decryptedCount: total } };
      const pump = decryptPump;
      if (added > 0 && total < s.decryption.encryptedTotal && pump) queueMicrotask(() => pump({ type: 'DECRYPT_CONTINUE' }));
      else console.info('[decrypt] chunked pass done', { total, encryptedTotal: s.decryption.encryptedTotal });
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

/** 握手列表变化后重新计算加密帧总数 */
function withDerived(s: AppState): AppState {
  if (!s.summary || !s.source) return s;
  const reader = makeFrameReader(s.source);
  const hs = mergeHs(s.decryption.handshakes, extractHandshakes(s.frames, reader));
  const encryptedTotal = s.frames.filter((f) => f.encrypted).length;
  return runKeys({ ...s, decryption: { ...s.decryption, handshakes: hs, encryptedTotal } });
}

/** 用每个 passphrase/pmk × 每个完整握手派生 PTK 校验 MIC；成功则缓存 TK 并批量解密 */
function runKeys(s: AppState): AppState {
  if (!s.source || !s.frames.length) return s;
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
      const body = eapolBodyOf(s.source, f);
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

function eapolBodyOf(source: ArrayBuffer, f: PcapFrame): Uint8Array | null {
  const bytes = getFrameBytes(source, f);
  if (!bytes) return null;
  const off = findEapolOff(bytes, f.linktype);
  if (off < 0) return null;
  // off = SNAP 起点（hdr+8）；EAPOL 头占 4B，key descriptor body 从 off+12 起、长度以 EAPOL bodyLength 为准，与合成侧口径一致
  const blen = (bytes[off + 2] << 8) | bytes[off + 3];
  const start = off + 4;
  const end = Math.min(bytes.length, start + (blen > 0 ? blen : 124));
  console.log('[analysis-store] eapolBodyOf frame', f.index, 'snapOff =', off, 'bodyLen field =', blen, 'start =', start, 'end =', end, 'frameLen =', bytes.length);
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
    summary: null, frames: [], byIdx: new Map(), source: null,
    selectedFlowId: null, selectedAnomalyId: null, parsing: false, parseError: null,
    decryption: emptyDec, utilization: [],
  });
  useEffect(() => { setDecryptPump(dispatch); return () => setDecryptPump(null); }, [dispatch]);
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
  console.info('[analyze] worker done', name, `frames=${summary.totalFrames} skipped=${summary.skippedFrames ?? 0}`, Math.round(performance.now() - t0) + 'ms');
  dispatch({ type: 'PARSE_DONE', summary, frames: summary.frames, source: buf });
  if (selAnomalyId && summary.anomalies.some((a) => a.id === selAnomalyId)) {
    console.info('[analyze] auto-select anomaly for verification', selAnomalyId);
    dispatch({ type: 'SELECT_ANOMALY', id: selAnomalyId });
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

/** 演示数据（selAnomalyId 用于验收复现「点击异常行→检查器渲染」路径） */
export function loadDemo(dispatch: (a: Action) => void, selAnomalyId?: string) {
  dispatch({ type: 'PARSE_START' });
  runAnalyze(buildSamplePcap(), 'demo_office_5g.pcap', dispatch, selAnomalyId).catch((e) => {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  });
}

/** 下载内置典型测试 pcap（供用户体验） */
export function downloadDemoPcap(): void {
  const buf = buildSamplePcap();
  downloadBlob(new Blob([buf], { type: 'application/vnd.tcpdump.pcap' }), 'packetscope_demo_office_5g.pcap');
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
    console.info('[loadDemoScenario] chunk+build done', id, Math.round(performance.now() - t0) + 'ms');
    await runAnalyze(buf, sc.fileName, dispatch, selAnomalyId);
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 下载指定典型异常场景的 pcap 文件（同样走场景组 chunk 增量加载） */
export function downloadDemoScenarioPcap(id: string): void {
  const sc = DEMO_SCENARIOS.find((s) => s.id === id);
  if (!sc) return;
  buildDemoPcap(id).then((buf) => {
    if (!buf) return;
    downloadBlob(new Blob([buf], { type: 'application/vnd.tcpdump.pcap' }), sc.fileName);
  });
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

/** 供 UI 懒解码协议树使用的帧原始字节读取器（source 缺失时返回 null） */
export function frameReader(source: ArrayBuffer | null) {
  return (f: PcapFrame) => (source ? getFrameBytes(source, f) : null);
}
