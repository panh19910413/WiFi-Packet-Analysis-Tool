// ============ 分析会话全局状态（Context + reducer）============
import { createContext, useContext, useMemo, useReducer, type ReactNode } from 'react';
import type { AnalysisSummary, PcapFrame, AnomalyPoint, DecryptionState, HandshakeRecord, KeyInput, ApUtilization } from '@/types/pcap';
import { analyzePcap, parsePcap, getFrameBytes } from './pcap-parser';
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

type Action =
  | { type: 'PARSE_START' }
  | { type: 'PARSE_DONE'; summary: AnalysisSummary; frames: PcapFrame[]; source: ArrayBuffer }
  | { type: 'PARSE_ERROR'; message: string }
  | { type: 'SELECT_FLOW'; id: string | null }
  | { type: 'SELECT_ANOMALY'; id: string | null }
  | { type: 'ADD_KEY'; key: KeyInput }
  | { type: 'REMOVE_KEY'; index: number }
  | { type: 'MERGE_HANDSHAKES'; extra: HandshakeRecord[] };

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
    case 'ADD_KEY': return runKeys({ ...s, decryption: { ...s.decryption, keys: [...s.decryption.keys, a.key], lastError: undefined } });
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
  // 清空旧解密标记后重新解密
  for (const f of s.frames) { if (f.encrypted) { f.decrypted = false; f.decSummary = undefined; f.decHex = undefined; f.decAscii = undefined; } }
  const decryptedCount = pairs.length ? ccmpDecryptFrames(s.frames, s.source, pairs) : 0;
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
  return bytes.subarray(off, Math.min(bytes.length, off + 124));
}

function findEapolOff(d: Uint8Array, lt: number): number {
  if (lt === 1) return ((d[12] << 8) | d[13]) === 0x888e ? 14 + 4 : -1;
  if (d.length < 24) return -1;
  const fc = d[0] | (d[1] << 8);
  const hdr = (fc & 0x0100) && (fc & 0x0200) ? 30 : 24;
  if (d.length < hdr + 10) return -1;
  if (d[hdr] === 0xaa && d[hdr + 1] === 0xaa && ((d[hdr + 8] << 8) | d[hdr + 9]) === 0x888e) return hdr + 14 + 4;
  return -1;
}

const Ctx = createContext<{ state: AppState; dispatch: (a: Action) => void } | null>(null);

export function AnalysisProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, {
    summary: null, frames: [], byIdx: new Map(), source: null,
    selectedFlowId: null, selectedAnomalyId: null, parsing: false, parseError: null,
    decryption: emptyDec, utilization: [],
  });
  const value = useMemo(() => ({ state, dispatch }), [state]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAnalysis() {
  const v = useContext(Ctx);
  if (!v) throw new Error('useAnalysis must be inside AnalysisProvider');
  return v;
}

/** 读取并解析用户文件 */
export async function parseFile(file: File, dispatch: (a: Action) => void) {
  dispatch({ type: 'PARSE_START' });
  try {
    const buf = await file.arrayBuffer();
    const summary = analyzePcap(buf, file.name, file.size);
    const frames = parsePcap(buf).frames as PcapFrame[];
    dispatch({ type: 'PARSE_DONE', summary, frames, source: buf });
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 演示数据（selAnomalyId 用于验收复现「点击异常行→检查器渲染」路径） */
export function loadDemo(dispatch: (a: Action) => void, selAnomalyId?: string) {
  dispatch({ type: 'PARSE_START' });
  try {
    const buf = buildSamplePcap();
    const summary = analyzePcap(buf, 'demo_office_5g.pcap', buf.byteLength);
    const frames = parsePcap(buf).frames as PcapFrame[];
    dispatch({ type: 'PARSE_DONE', summary, frames, source: buf });
    if (selAnomalyId && summary.anomalies.some((a) => a.id === selAnomalyId)) {
      console.info('[loadDemo] auto-select anomaly for verification', selAnomalyId);
      dispatch({ type: 'SELECT_ANOMALY', id: selAnomalyId });
    }
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 下载内置典型测试 pcap（供用户体验） */
export function downloadDemoPcap(): void {
  import('./pcap-export').then(({ downloadBlob }) => {
    const buf = buildSamplePcap();
    downloadBlob(new Blob([buf], { type: 'application/vnd.tcpdump.pcap' }), 'packetscope_demo_office_5g.pcap');
  });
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
    const summary = analyzePcap(buf, sc.fileName, buf.byteLength);
    const frames = parsePcap(buf).frames as PcapFrame[];
    dispatch({ type: 'PARSE_DONE', summary, frames, source: buf });
    if (selAnomalyId && summary.anomalies.some((a) => a.id === selAnomalyId)) {
      console.info('[loadDemoScenario] auto-select anomaly for verification', id, selAnomalyId);
      dispatch({ type: 'SELECT_ANOMALY', id: selAnomalyId });
    }
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 下载指定典型异常场景的 pcap 文件（同样走场景组 chunk 增量加载） */
export function downloadDemoScenarioPcap(id: string): void {
  const sc = DEMO_SCENARIOS.find((s) => s.id === id);
  if (!sc) return;
  Promise.all([buildDemoPcap(id), import('./pcap-export')] as const).then(([buf, { downloadBlob }]) => {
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
