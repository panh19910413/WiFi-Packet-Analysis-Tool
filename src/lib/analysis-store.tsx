// ============ 分析会话全局状态（Context + reducer）============
import { createContext, useContext, useEffect, useMemo, useReducer, type ReactNode } from 'react';
import type { AnalysisSummary, PcapFrame, AnomalyPoint, DecryptionState, HandshakeRecord, KeyInput, ApUtilization, StaApFlow, TargetGroup, StreamPattern, StreamEvent } from '@/types/pcap';
import { parsePcap, getFrameBytes } from './pcap-parser';
import { detectAnomalies, detectAnomaliesAsync, type DetectionResult } from './diagnostics';
import { analyzePcapAsync } from './analyze-worker';
import { buildSubPcapFromSegments } from './pcap-export';
import { outputArtifact } from './output-store';
import { buildSamplePcap } from './sample-data';
import { DEMO_SCENARIOS, buildDemoPcap } from './demo-library';
import { extractHandshakes, extractHandshakesAsync, makeFrameReader, eapolFrameOf } from './eapol-extract';
import { derivePmk, derivePtk, verifyEapolMic, eapolKeyVersion, computePmkid, hexToBytes, bytesToHex, macToBytes } from './wpa-crypto';
import { cacheTemporalKey, ccmpDecryptFrames, ccmpDecryptFramesAsync, ccmpDecryptFramesViaReader, clearTkCache } from './ccmp-run';
import { analyzeApUtilization } from './ap-utilization';
import { scanPcapIndex, makeAsyncFrameReader, readRawRange, STREAM_THRESHOLD, type FsaFileHandle } from './pcap-index';
import { loadBackupDir } from './backup-store';
import { makeGiantPcapHandle } from './giant-pcap-synth';
import { detectTargetGroups, pinTargetGroup } from './target-group';
import { detectStreamPatterns } from './stream-pattern';
import { buildEvents } from './event-engine';
import { attributeEvents } from './event-attribution';
import { loadPcapFolder, makeMultiFileReader, makeMultiFileAsyncReader, hasStreamFolder, type SourceFile } from './multi-file';
import { loadPcapFolderStreaming, FOLDER_STREAM_THRESHOLD } from './folder-stream';
import { getSessionRemoteUrl, saveSession, setSessionRemoteUrl, updateSessionUi, type PersistableHandle, type SessionSourceRef } from './session-store';
import { makeRemoteHandle, probeRemote, verifyRemotePcap } from './remote-fetch';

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
// 流式解密游标：分片泵从上次扫到的位置继续，单批全解不开时也能继续推进
let decryptCursor = 0;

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
  | { type: 'MERGE_ANOMALIES'; anomalies: AnomalyPoint[]; total: number; sampled: boolean }
  | { type: 'ADD_KEY'; key: KeyInput }
  | { type: 'REMOVE_KEY'; index: number }
  | { type: 'MERGE_HANDSHAKES'; extra: HandshakeRecord[] }
  | { type: 'DECRYPT_CONTINUE' }
  | { type: 'MERGE_DECRYPTED'; added: number; done: number }
  | { type: 'APPLY_KEYS_STREAM'; installed: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }>; lastError?: string }
  | { type: 'SELECT_GROUP'; id: string | null }
  | { type: 'PIN_GROUP'; bssid: string }
  | { type: 'MERGE_EVENTS'; events: StreamEvent[] }
  /** 会话恢复：仅结论快照（无帧字节）时直接还原视图，不假装能逐帧解码 */
  | { type: 'RESTORE_SESSION'; summary: AnalysisSummary; events: StreamEvent[]; utilization: ApUtilization[]; flowId: string | null; anomalyId: string | null; groupId: string | null };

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

/**
 * AP 范围切换后把选中态一起收敛：不属于新范围的流 / 异常点 / 帧一律清空。
 * 原先只改 activeGroupId，中栏按「新 AP ∩ 旧流」过滤后显示空表，
 * 右栏与概览却仍按旧流、旧异常点统计，同一屏出现两个范围。
 */
export function selectionInScope(
  s: AppState,
  groupId: string | null,
): Pick<AppState, 'selectedFlowId' | 'selectedAnomalyId' | 'selectedFrameIndex'> {
  const sum = s.summary;
  if (!sum) return { selectedFlowId: null, selectedAnomalyId: null, selectedFrameIndex: null };
  let flowId = s.selectedFlowId;
  let anomalyId = s.selectedAnomalyId;
  if (groupId) {
    const bssid = groupId.replace(/^tg_/, '');
    const inScope = (fid: string) => {
      const fl = sum.flows.find((x) => x.id === fid);
      return !!fl && fl.apMac.replace(/:/g, '') === bssid;
    };
    if (flowId && !inScope(flowId)) flowId = null;
    if (anomalyId) {
      const ap = sum.anomalies.find((x) => x.id === anomalyId);
      if (!ap || !inScope(ap.flowId)) anomalyId = null;
    }
  }
  // 选中项真的变了才清帧定位：帧号属于旧异常点/旧流，留着会让协议树指着无关帧
  const changed = flowId !== s.selectedFlowId || anomalyId !== s.selectedAnomalyId;
  if (import.meta.env.DEV && (groupId || changed)) {
    console.log(
      `[selection-in-scope] group=${groupId ?? '全部'} 流 ${s.selectedFlowId ?? '无'}→${flowId ?? '无'} 异常 ${s.selectedAnomalyId ?? '无'}→${anomalyId ?? '无'} 帧定位${changed ? '清空' : '保留'}`,
    );
  }
  return {
    selectedFlowId: flowId,
    selectedAnomalyId: anomalyId,
    selectedFrameIndex: changed ? null : s.selectedFrameIndex,
  };
}

function reducer(s: AppState, a: Action): AppState {
  switch (a.type) {
    case 'PARSE_START': return { ...s, parsing: true, parseError: null };
    case 'PARSE_DONE':
    case 'PARSE_DONE_STREAM':
    case 'PARSE_DONE_MULTI': {
      const byIdx = new Map(a.frames.map((f) => [f.index, f]));
      clearTkCache();
      // 新会话的帧列表整体换掉，流式解密游标必须归零，否则会从旧文件的帧号继续，跳过新帧头部
      decryptCursor = 0;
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
    case 'SELECT_GROUP': return { ...s, activeGroupId: a.id, ...selectionInScope(s, a.id) };
    case 'PIN_GROUP': {
      const groupId = `tg_${a.bssid.replace(/:/g, '')}`;
      return {
        ...s, targetGroups: pinTargetGroup(s.targetGroups, a.bssid), activeGroupId: groupId,
        ...selectionInScope(s, groupId),
      };
    }
    case 'MERGE_EVENTS': return { ...s, events: a.events };
    case 'RESTORE_SESSION': {
      // 只还原结论：frames 为空，协议树/解密/导出会走各自的空态分支，
      // 绝不能把空帧数组当成「已解析 0 帧」的正常会话（否则报告里会写出 0 帧结论）
      const restored: AppState = {
        ...s, parsing: false, parseError: null,
        summary: a.summary, frames: a.summary.frames, byIdx: new Map(a.summary.frames.map((f) => [f.index, f])),
        source: null, fileHandle: null, sourceFiles: [],
        utilization: a.utilization, events: a.events,
        selectedFlowId: a.flowId ?? pickDefaultFlow(a.summary.flows, a.summary.anomalies),
        selectedAnomalyId: a.anomalyId, selectedFrameIndex: null,
        activeGroupId: a.groupId, patterns: [], targetGroups: [],
      };
      // 恢复的选中态同样要落在 AP 范围内：旧流可能已被新会话的不同 BSSID 取代
      return { ...restored, ...selectionInScope(restored, restored.activeGroupId) };
    }
    case 'MERGE_ANOMALIES': {
      // 流式补检回写：替换 anomalies 并同步各流异常计数
      if (!s.summary) return s;
      const counts = new Map<string, number>();
      for (const ap of a.anomalies) counts.set(ap.flowId, (counts.get(ap.flowId) ?? 0) + 1);
      const flows = s.summary.flows.map((fl) => ({ ...fl, anomalyCount: counts.get(fl.id) ?? 0 }));
      // 异常点变化后事件状态机需重算（归属/归因依赖最新的流与利用率）
      const next: AppState = { ...s, summary: { ...s.summary, anomalies: a.anomalies, anomalyTotal: a.total, anomalySampled: a.sampled, flows } };
      return { ...next, events: withEvents(next, a.anomalies) };
    }
    case 'MERGE_HANDSHAKES': {
      const merged = mergeHs(s.decryption.handshakes, a.extra);
      // 流式模式：握手合并后把暂存的口令全部重放一遍，触发异步 MIC 校验链路
      if (a.extra.length && (s.fileHandle || hasStreamFolder(s.sourceFiles)) && !s.source) {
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
        const from = decryptCursor;
        void ccmpDecryptFramesAsync(s.frames, makeAsyncFrameReader(s.fileHandle), s.decryption.installed, 1200, from)
          .then((res) => {
            decryptRunning = false;
            // 收敛由「游标是否推进」决定。旧判据是 added===0 就收工：
            // 某一批候选帧若恰好全部解不开（缺 GTK、KeyID 不匹配等），泵会误判为已完成，
            // 其后的可解帧再也不被扫描，大文件解密结果总是缺一块。
            decryptCursor = Math.max(decryptCursor, res.next);
            if (import.meta.env.DEV) {
              console.log(`[decrypt] 流式分片：游标 ${from}→${decryptCursor}/${s.frames.length}，本批候选 ${res.countInBatch} 帧，新增 ${res.added}，累计 ${res.done}`);
            }
            if (!pump) return;
            if (res.countInBatch === 0) {
              if (import.meta.env.DEV) console.log('[decrypt] 游标之后已无候选帧，流式解密结束');
              return;
            }
            if (res.added > 0) pump({ type: 'MERGE_DECRYPTED', added: res.added, done: res.done });
            else if (decryptCursor < s.frames.length) pump({ type: 'DECRYPT_CONTINUE' });
          })
          .catch((e) => { decryptRunning = false; console.error('[decrypt] streaming pass failed', e); });
        return s;
      }
      if (!s.source && s.sourceFiles.length && hasStreamFolder(s.sourceFiles)) {
        // 超大目录：与单文件流式同一套分片泵与游标判据，只是帧字节按 sourceFileId 现切
        if (decryptRunning) return s;
        decryptRunning = true;
        const from = decryptCursor;
        void ccmpDecryptFramesAsync(s.frames, makeMultiFileAsyncReader(s.sourceFiles), s.decryption.installed, 1200, from)
          .then((res) => {
            decryptRunning = false;
            decryptCursor = Math.max(decryptCursor, res.next);
            if (import.meta.env.DEV) {
              console.log(`[decrypt] 文件夹分片：游标 ${from}→${decryptCursor}/${s.frames.length}，本批候选 ${res.countInBatch} 帧，新增 ${res.added}，累计 ${res.done}`);
            }
            if (!pump) return;
            if (res.countInBatch === 0) return;
            if (res.added > 0) pump({ type: 'MERGE_DECRYPTED', added: res.added, done: res.done });
            else if (decryptCursor < s.frames.length) pump({ type: 'DECRYPT_CONTINUE' });
          })
          .catch((e) => { decryptRunning = false; console.error('[decrypt] folder pass failed', e); });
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
      // 回写后按游标继续下一批（是否收工由 DECRYPT_CONTINUE 的游标判定，不在这里猜）
      const pump = decryptPump;
      if (pump && decryptCursor < s.frames.length) queueMicrotask(() => pump({ type: 'DECRYPT_CONTINUE' }));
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

/**
 * 清空上一轮的全部明文与解密标记，并把流式游标归零。
 * 换口令 / 移除密钥 / 重新安装密钥后必须从零重解：否则旧密钥解出的明文与「已解密」标记原地保留，
 * 界面继续展示上一套密钥的结果，流统计与导出也跟着虚高。
 */
function resetDecrypted(s: AppState): void {
  let cleared = 0;
  for (const f of s.frames) {
    if (!f.encrypted) continue;
    if (f.decrypted) cleared++;
    f.decrypted = false;
    f.decKeySource = undefined;
    f.decKeyId = undefined;
    f.decSummary = undefined;
    f.decHex = undefined;
    f.decAscii = undefined;
    f.amsduSubframes = undefined;
    // 明文回填过的 L3/L4 字段同样属于旧结果，重解成功后会由 summarizePlain 写回
    if (f.decKeySource === undefined && f.decrypted === false) {
      f.srcIP = undefined; f.dstIP = undefined; f.ipProto = undefined;
      f.srcPort = undefined; f.dstPort = undefined; f.tcpFlags = undefined; f.icmpType = undefined;
    }
  }
  if (s.summary) for (const fl of s.summary.flows) fl.decryptedFrames = 0;
  decryptCursor = 0;
  if (import.meta.env.DEV) console.log(`[analysis-store] 已清空上一轮解密结果（${cleared} 帧），流式游标归零`);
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
    .then((det) => {
      if (det.points.length) decryptPump?.({ type: 'MERGE_ANOMALIES', anomalies: det.points, total: det.total, sampled: det.sampled });
    })
    .catch((e) => console.error('[analysis-store] stream anomaly detection failed', e));
  return withP0Derived(base);
}

/** 多文件会话派生：字节分散在各源文件里，握手提取按 sourceFileId 路由到对应文件 */
function withDerivedMulti(s: AppState): AppState {
  if (!s.summary || !s.sourceFiles.length) return s;
  const encryptedTotal = decryptableTotal(s);
  // 超大目录（流式源）：没有内存字节，握手提取与协议树补检都必须异步切片读
  if (hasStreamFolder(s.sourceFiles)) {
    const base: AppState = { ...s, decryption: { ...s.decryption, encryptedTotal } };
    const read = makeMultiFileAsyncReader(s.sourceFiles);
    void extractHandshakesAsync(s.frames, read)
      .then((hs) => decryptPump?.({ type: 'MERGE_HANDSHAKES', extra: hs }))
      .catch((e) => console.error('[analysis-store] folder handshake extraction failed', e));
    void detectAnomaliesAsync(s.frames as never, s.summary.flows, s.byIdx as never, read)
      .then((det) => {
        if (det.points.length) decryptPump?.({ type: 'MERGE_ANOMALIES', anomalies: det.points, total: det.total, sampled: det.sampled });
      })
      .catch((e) => console.error('[analysis-store] folder anomaly detection failed', e));
    return withP0Derived(base);
  }
  const reader = makeMultiFileReader(s.sourceFiles);
  const hs = mergeHs(s.decryption.handshakes, extractHandshakes(s.frames, reader));
  const base = runKeys({ ...s, decryption: { ...s.decryption, handshakes: hs, encryptedTotal } });
  return withP0Derived(base);
}

/** 用每个 passphrase/pmk × 每个完整握手派生 PTK 校验 MIC；成功则缓存 TK 并批量解密 */
function runKeys(s: AppState): AppState {
  if ((!s.source && !s.fileHandle && !s.sourceFiles.length) || !s.frames.length) return s;
  // 明文与解密游标必须在两条分支之前统一清空：旧实现的清理写在同步分支末尾，
  // 流式分支在那之前就 return 了 —— 换口令/重装密钥后，旧明文与「已解密」标记原地保留，
  // 界面继续展示上一套密钥解出来的内容，流统计也跟着虚高。
  resetDecrypted(s);
  // 流式模式：MIC 校验需读盘 → 异步完成后经 APPLY_KEYS_STREAM 回写
  if (s.fileHandle && !s.source) {
    const handle = s.fileHandle;
    void runKeysStream(s, makeAsyncFrameReader(handle))
      .then((r) => decryptPump?.({ type: 'APPLY_KEYS_STREAM', installed: r.installed, lastError: r.lastError }))
      .catch((e) => console.error('[analysis-store] runKeysStream failed', e));
    // 校验期间先摘掉旧密钥对，避免旧密钥继续解出帧、与新密钥结果混在一起
    return { ...s, decryption: { ...s.decryption, installed: [], decryptedCount: 0 } };
  }
  // 超大目录：帧字节在各源文件里，MIC 校验与解密同样走异步切片读
  if (hasStreamFolder(s.sourceFiles) && !s.source) {
    const read = makeMultiFileAsyncReader(s.sourceFiles);
    void runKeysStream(s, read)
      .then((r) => decryptPump?.({ type: 'APPLY_KEYS_STREAM', installed: r.installed, lastError: r.lastError }))
      .catch((e) => console.error('[analysis-store] runKeysStream (folder) failed', e));
    return { ...s, decryption: { ...s.decryption, installed: [], decryptedCount: 0 } };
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
      const eapol = s.source ? eapolFrameLocal(s.source, f) : eapolFrameMulti(s.sourceFiles, f);
      if (!eapol) continue;
      if (verifyEapolMic(ptk.subarray(0, 16), eapol)) {
        if (import.meta.env.DEV) console.log('[analysis-store] MIC 校验通过', hs.staMac, '↔', hs.apMac, 'EAPOL 帧长=' + eapol.length, '版本=' + eapolKeyVersion(eapol), 'linktype=' + f.linktype);
        if (hs.msg1Frame) hs.pmkid = bytesToHex(computePmkid(pmk, macToBytes(hs.apMac), macToBytes(hs.staMac)));
        cacheTemporalKey(hs.staMac, hs.apMac, pmk, hs);
        if (!pairs.some((p) => p.staMac === hs.staMac && p.apMac === hs.apMac)) {
          pairs.push({ staMac: hs.staMac, apMac: hs.apMac, via: key.kind, micOk: true });
        }
      }
    }
  }
  // 明文已在函数入口统一清空（resetDecrypted），这里只负责装密钥后启动分片泵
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
      const bytes = await readFrame(f);
      if (!bytes) continue;
      const eapol = eapolFrameOf(bytes, f.linktype);
      if (!eapol) continue;
      if (verifyEapolMic(ptk.subarray(0, 16), eapol)) {
        if (import.meta.env.DEV) console.log('[analysis-store] MIC 校验通过（流式）', hs.staMac, '↔', hs.apMac, 'EAPOL 帧长=' + eapol.length, '版本=' + eapolKeyVersion(eapol));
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

/** 单源会话：按帧偏移取字节后走统一 EAPOL 定位（linktype 随帧记录携带，Radiotap/Prism 都在此跳过） */
function eapolFrameLocal(source: ArrayBuffer, f: PcapFrame): Uint8Array | null {
  const bytes = getFrameBytes(source, f);
  return bytes ? eapolFrameOf(bytes, f.linktype) : null;
}

/** 多文件会话：按 sourceFileId 路由到对应源文件取帧字节 */
function eapolFrameMulti(files: SourceFile[], f: PcapFrame): Uint8Array | null {
  const bytes = makeMultiFileReader(files)(f);
  return bytes ? eapolFrameOf(bytes, f.linktype) : null;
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
  // 会话快照：解析完成后自动落库，关掉页面再打开可「继续上次分析」。
  // 句柄来源优先（可完整还原），其次是远端直链，普通本地文件只能存结论快照。
  useEffect(() => {
    if (!state.summary || state.parsing) return;
    const remote = getSessionRemoteUrl();
    const source: SessionSourceRef = state.fileHandle
      ? { kind: 'handle', handle: state.fileHandle as unknown as PersistableHandle }
      : remote ? { kind: 'remote', url: remote } : { kind: 'file' };
    void saveSession({
      summary: state.summary,
      utilization: state.utilization,
      events: state.events,
      source,
      ui: { flowId: state.selectedFlowId, anomalyId: state.selectedAnomalyId, groupId: state.activeGroupId },
    });
  }, [state.summary, state.utilization, state.events, state.fileHandle, state.parsing]);
  // 选中态单独轻量保存：点一条异常就重写整份快照（含 flows/anomalies）代价太高
  useEffect(() => {
    void updateSessionUi({ flowId: state.selectedFlowId, anomalyId: state.selectedAnomalyId, groupId: state.activeGroupId });
  }, [state.selectedFlowId, state.selectedAnomalyId, state.activeGroupId]);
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
  const det: DetectionResult = frames.length ? safeDetect(frames, flows, byIdx) : { points: [], total: 0, sampled: false };
  return {
    fileName, fileSize, linktype,
    captureStart: frames[0]?.tsMs ?? 0,
    captureEnd: frames[frames.length - 1]?.tsMs ?? 0,
    totalFrames: frames.length, parsedFrames: frames.length,
    frames, flows, anomalies: det.points, anomalyTotal: det.total, anomalySampled: det.sampled, warnings: scanWarnings,
    skippedFrames: 0, parseErrors: [],
  };
}

function safeDetect(frames: PcapFrame[], flows: StaApFlow[], byIdx: Map<number, PcapFrame>): DetectionResult {
  try {
    // 流式模式无整内存 buffer：传 null → diagnostics 中依赖 dissect 的深度标注自动跳过
    return detectAnomalies(frames as never, flows, byIdx as never, null);
  } catch (e) {
    console.error('[pcap-index] anomaly detection failed', e);
    return { points: [], total: 0, sampled: false };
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
): Promise<DetectionResult> {
  try {
    const read = makeAsyncFrameReader(handle);
    return await detectAnomaliesAsync(
      frames as never, flows, byIdx as never,
      async (f) => (await read(f)) ?? null,
    );
  } catch (e) {
    console.error('[pcap-index] streaming anomaly detection failed', e);
    return { points: [], total: 0, sampled: false };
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
  onProgress?: (p: { done: number; total: number; name: string; frames: number; bytesRead?: number; totalBytes?: number }) => void,
  signal?: AbortSignal,
) {
  dispatch({ type: 'PARSE_START' });
  try {
    const totalBytes = files.reduce((a, f) => a + f.size, 0);
    // 超大目录：旧链路对每个 File 整份 arrayBuffer()，几 GB 的文件在 Chromium 里直接抛
    // NotReadableError、整个目录连一帧都出不来。超过阈值改走逐文件分块索引（不整份读入内存）。
    const r = totalBytes > FOLDER_STREAM_THRESHOLD
      ? await loadPcapFolderStreaming(files, onProgress, signal)
      : await loadPcapFolder(files, onProgress, signal);
    dispatch({ type: 'PARSE_DONE_MULTI', summary: r.summary, frames: r.summary.frames, sourceFiles: r.sources });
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

/** 远端直链整载内存的上限：超过就必须走 Range 流式，否则标签页直接被吃空 */
const URL_MEMORY_CAP = 256 * 1024 * 1024;
/** 探测超时：地址挂住时不能让工作台无限等待，必须给出明确失败 */
const URL_PROBE_TIMEOUT_MS = 30_000;

/** 从 URL 里取一个可读文件名（去掉 query，解码失败原样用） */
function nameFromUrl(url: string): string {
  const raw = url.split('?')[0].split('/').filter(Boolean).pop() || 'remote_capture.pcap';
  try { return decodeURIComponent(raw); } catch { return raw; }
}

function fmtSize(n: number): string {
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(1)} GB`;
  if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
  return `${Math.round(n / 1024)} KB`;
}

/**
 * URL 直链直接分析：供 `?pcapUrl=` 分享/验收入口复用，也方便把线上抓包地址直接灌进工作台。
 * 先探测再取数：服务端支持 Range 时走流式索引（与本地大文件同一条链路），
 * 不支持 Range 的小文件才整载；超过上限且无 Range 时明确报错，而不是把标签页拖死。
 * 失败统一走 PARSE_ERROR，由 ParseErrorBanner 常驻提示，不静默失败。
 */
export async function loadPcapUrl(url: string, dispatch: (a: Action) => void) {
  const ac = new AbortController();
  const timer = setTimeout(
    () => ac.abort(new DOMException(`拉取远端抓包超时（${URL_PROBE_TIMEOUT_MS / 1000}s 无响应）`, 'TimeoutError')),
    URL_PROBE_TIMEOUT_MS,
  );
  try {
    const name = nameFromUrl(url);
    // 登记来源：会话快照据此走「重新拉取即可完整还原」，重开页面不用再找文件
    setSessionRemoteUrl(url);
    const meta = await probeRemote(url, ac.signal);
    if (!meta.size) throw new Error('无法获取远端抓包大小，请确认地址可访问且返回 Content-Length');
    if (meta.rangeSupported) {
      // 魔数校验放在建索引之前：地址填成 HTML 页面时立刻失败，不会先扫出一堆垃圾帧
      const size = await verifyRemotePcap(url, ac.signal);
      clearTimeout(timer);
      await parseFileStreaming(makeRemoteHandle(url, size), name, size, dispatch);
      return;
    }
    if (meta.size > URL_MEMORY_CAP) {
      throw new Error(
        `远端抓包 ${fmtSize(meta.size)} 且服务端不支持 Range，无法按块拉取；请改用支持 Range 的直接下载地址，
或先下载到本地再拖入`,
      );
    }
    const res = await fetch(url, { credentials: 'omit', signal: ac.signal });
    if (!res.ok) throw new Error(`拉取抓包失败（HTTP ${res.status}）`);
    const buf = await res.arrayBuffer();
    await parseFile(new File([buf], name, { type: 'application/vnd.tcpdump.pcap' }), dispatch);
  } catch (e) {
    // 超时被 abort 时各浏览器抛的错类型不一，统一换成可读文案
    const msg = ac.signal.aborted
      ? `拉取远端抓包超时（${URL_PROBE_TIMEOUT_MS / 1000}s 无响应）`
      : e instanceof Error ? e.message : String(e);
    dispatch({ type: 'PARSE_ERROR', message: msg });
  } finally {
    clearTimeout(timer);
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

/** 超大目录的上下文导出：逐文件现读连续区间再拼，避免整份文件进内存 */
async function buildMultiContextPcapStreaming(files: SourceFile[], linktype: number, list: PcapFrame[]): Promise<Blob | null> {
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
    if (!src?.file) continue;
    const first = frames[0];
    const last = frames[frames.length - 1];
    const isNg = (last as unknown as { _ngDataOff?: number })._ngDataOff !== undefined;
    const start = first.offset;
    const end = isNg
      ? last.offset + ((last as unknown as { _ngBlockLen?: number })._ngBlockLen ?? last.capturedLen + 40)
      : last.offset + 16 + last.capturedLen;
    const raw = await src.file.slice(start, Math.min(end, src.file.size)).arrayBuffer();
    if (!raw.byteLength) continue;
    // 只让第一个分片写全局头：多次拼全局头会得到结构非法的 pcap
    blobs.push(buildSubPcapFromSegments(raw, linktype, frames, start, !headerDone));
    headerDone = true;
  }
  if (!blobs.length) return null;
  return new Blob(blobs, { type: 'application/vnd.tcpdump.pcap' });
}

/** 多文件会话的帧读取器：按 sourceFileId 路由到对应源文件 */
export function frameReaderMulti(files: SourceFile[]) {
  return makeMultiFileReader(files);
}

/** 流式模式异步帧读取器（供 ContextInspector 等按需读盘解码）；非流式会话返回 null */
export function frameReaderAsync(state: AppState): ((f: PcapFrame) => Promise<Uint8Array | null>) | null {
  if (state.fileHandle) return makeAsyncFrameReader(state.fileHandle);
  // 超大目录：没有单一句柄，按帧的 sourceFileId 路由到对应 File 切片
  if (state.sourceFiles.length && hasStreamFolder(state.sourceFiles)) return makeMultiFileAsyncReader(state.sourceFiles);
  return null;
}

/** 上下文窗口 → 小 pcap：内存模式直接切片；流式模式一次读盘取连续区间后按帧偏移重建 */
export async function buildContextPcap(state: AppState, list: PcapFrame[]): Promise<Blob | null> {
  if (!state.summary || !list.length) return null;
  const linktype = state.summary.linktype;
  if (state.source) return buildSubPcapFromSegments(state.source, linktype, list);
  // 多文件会话：按 sourceFileId 分组，逐文件切片后合并成一个 pcap
  if (state.sourceFiles.length) {
    if (hasStreamFolder(state.sourceFiles)) return buildMultiContextPcapStreaming(state.sourceFiles, linktype, list);
    return buildMultiContextPcap(state.sourceFiles, linktype, list);
  }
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
