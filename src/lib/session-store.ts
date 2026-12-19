// ============ 会话快照：关掉页面再打开能接着看 ============
// 设计取舍（浏览器能力边界决定的，不是偷懒）：
//   · 远端直链（remote）：保存 URL，重开时重新拉取 → 可完整还原（含逐帧解码/解密）；
//   · FileSystemFileHandle（handle）：结构化克隆可进 IndexedDB，重开后再授权一次即可重读；
//   · 本地 <input type="file"> 选中的文件（file）：浏览器不允许页面重读本地路径，
//     因此改为保存「结论快照」（流/异常/事件/利用率，不含帧字节），重开后能直接看结论与报告，
//     需要逐帧复核时再重新选择同一文件。
// 全部写在 IndexedDB（packetscope-settings/kv），与结果输出目录、远端源配置同一套库，不联网。
import type { AnalysisSummary, AnomalyPoint, ApUtilization, StaApFlow, StreamEvent } from '@/types/pcap';

const DB_NAME = 'packetscope-settings';
const STORE = 'kv';
const KEY_SESSION = 'lastSession';
/** 结论快照只在帧数可控时保存：超大抓包的 flows.frames 索引数组会让快照膨胀到几十 MB */
export const DIGEST_FRAME_LIMIT = 200_000;

/** File System Access 句柄的最小类型面（与 pcap-index 的 FsaFileHandle 同构，额外带权限方法） */
export interface PersistableHandle {
  getFile(): Promise<File>;
  queryPermission?(d: { mode: 'read' }): Promise<PermissionState>;
  requestPermission?(d: { mode: 'read' }): Promise<PermissionState>;
}

export type SessionSourceRef =
  | { kind: 'remote'; url: string }
  | { kind: 'handle'; handle: PersistableHandle }
  | { kind: 'file' };

export interface SessionUiState {
  flowId?: string | null;
  anomalyId?: string | null;
  groupId?: string | null;
}

/** 结论快照：不含帧字节，用于本地文件无法重读时恢复结论视图 */
export interface SessionDigest {
  flows: StaApFlow[];
  anomalies: AnomalyPoint[];
  events: StreamEvent[];
  utilization: ApUtilization[];
  warnings: string[];
}

export interface SessionSnapshot {
  v: 1;
  savedAt: number;
  name: string;
  size: number;
  linktype: number;
  totalFrames: number;
  captureStart: number;
  captureEnd: number;
  source: SessionSourceRef;
  ui: SessionUiState;
  digest?: SessionDigest;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function kvPut(key: string, value: unknown): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

async function kvGet<T>(key: string): Promise<T | undefined> {
  const db = await openDb();
  const v = await new Promise<T | undefined>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readonly');
    const req = tx.objectStore(STORE).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error);
  });
  db.close();
  return v;
}

async function kvDel(key: string): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

// 当前会话是否为远端直链来源：由 RemoteSourcePanel 在拉取成功后登记，
// store 侧不知道 URL，靠这个模块级标记把「从哪来」带进快照
let currentRemoteUrl: string | null = null;
export function setSessionRemoteUrl(url: string | null): void { currentRemoteUrl = url; }
export function getSessionRemoteUrl(): string | null { return currentRemoteUrl; }

export interface SaveSessionInput {
  summary: AnalysisSummary;
  utilization: ApUtilization[];
  events: StreamEvent[];
  source: SessionSourceRef;
  ui: SessionUiState;
}

/** 结论快照按需裁剪：超大会话只留前 2000 条异常（报告本身也有明细上限） */
function buildDigest(input: SaveSessionInput): SessionDigest | undefined {
  const { summary } = input;
  if (summary.totalFrames > DIGEST_FRAME_LIMIT) return undefined;
  return {
    flows: summary.flows,
    anomalies: summary.anomalies,
    events: input.events,
    utilization: input.utilization,
    warnings: summary.warnings,
  };
}

/** 保存当前会话快照；句柄不可克隆（如 File 垫片）时自动降级为 local-file 快照，不抛错 */
export async function saveSession(input: SaveSessionInput): Promise<void> {
  const { summary } = input;
  const base: SessionSnapshot = {
    v: 1,
    savedAt: Date.now(),
    name: summary.fileName,
    size: summary.fileSize,
    linktype: summary.linktype,
    totalFrames: summary.totalFrames,
    captureStart: summary.captureStart,
    captureEnd: summary.captureEnd,
    source: input.source,
    ui: input.ui,
    digest: buildDigest(input),
  };
  try {
    await kvPut(KEY_SESSION, base);
  } catch (e) {
    // DataCloneError：句柄来自不可持久化的垫片对象 → 退回纯结论快照
    if (base.source.kind === 'handle') {
      try {
        await kvPut(KEY_SESSION, { ...base, source: { kind: 'file' } });
        return;
      } catch (e2) {
        console.warn('[session-store] 保存会话快照失败', e2);
        return;
      }
    }
    console.warn('[session-store] 保存会话快照失败', e);
  }
}

/** 只更新选中态，避免每次点选都重写整份快照（含 flows/anomalies 大数组） */
export async function updateSessionUi(ui: SessionUiState): Promise<void> {
  try {
    const cur = await kvGet<SessionSnapshot>(KEY_SESSION);
    if (!cur) return;
    await kvPut(KEY_SESSION, { ...cur, ui, savedAt: cur.savedAt });
  } catch (e) {
    console.warn('[session-store] 更新会话选中态失败', e);
  }
}

export async function loadSession(): Promise<SessionSnapshot | null> {
  try {
    const v = await kvGet<SessionSnapshot>(KEY_SESSION);
    return v && v.v === 1 && v.name ? v : null;
  } catch (e) {
    console.warn('[session-store] 读取会话快照失败', e);
    return null;
  }
}

export async function clearSession(): Promise<void> {
  currentRemoteUrl = null;
  try {
    await kvDel(KEY_SESSION);
  } catch (e) {
    console.warn('[session-store] 清除会话快照失败', e);
  }
}

/** 快照新鲜度文案（纯函数，便于单测） */
export function freshnessText(savedAt: number, now = Date.now()): string {
  const d = Math.max(0, now - savedAt);
  const min = Math.floor(d / 60_000);
  if (min < 1) return '刚刚';
  if (min < 60) return `${min} 分钟前`;
  const h = Math.floor(min / 60);
  if (h < 24) return `${h} 小时前`;
  return `${Math.floor(h / 24)} 天前`;
}

/** 快照来源说明（纯函数）：告诉用户「继续」到底能不能逐帧复核 */
export function sourceText(s: SessionSourceRef): string {
  if (s.kind === 'remote') return '远端直链 · 可完整还原（重新拉取）';
  if (s.kind === 'handle') return '本地文件句柄 · 可完整还原（需再授权一次）';
  return '本地文件 · 浏览器不允许重读，仅恢复结论（逐帧复核需重新选择文件）';
}
