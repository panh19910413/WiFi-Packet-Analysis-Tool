// ============ 远端抓包源：HTTP 直链配置持久化 + 拉取记录 ============
// 浏览器无法建立 SCP/SSH 连接（无原始 TCP、无 SSH 客户端），因此远端取数走 HTTP(S) 直链：
// 抓包服务器上以静态文件服务暴露 pcap 目录，这里保存「服务器地址 + 文件路径」组合，
// 点击分析时用 Range 请求流式拉取，交给现有 parseFileStreaming 链路做分块索引。

const DB_NAME = 'packetscope-settings';
const STORE = 'kv';
const KEY_SOURCES = 'remoteSources';
const KEY_HISTORY = 'remoteHistory';
const HISTORY_MAX = 50;

/** 一套远端抓包源配置 */
export interface RemoteSource {
  id: string;
  /** 显示名，如「实验室 AP 抓包机」 */
  label: string;
  /** 服务器根地址，如 http://10.0.0.20:8080 */
  baseUrl: string;
  /** 相对路径或完整文件名，如 captures/2026-12-17.pcap */
  path: string;
  /** 备注 */
  note?: string;
  /** 最近一次使用时间（毫秒） */
  lastUsedAt?: number;
}

/** 一次远端拉取的分析记录 */
export interface RemoteHistoryEntry {
  id: string;
  sourceId: string;
  label: string;
  url: string;
  fileName: string;
  /** 文件字节数（服务端 Content-Length，未知为 0） */
  size: number;
  /** 拉取完成时间 */
  at: number;
  /** 分析结果：帧数 / 异常点数；失败时 ok=false */
  ok: boolean;
  frames?: number;
  anomalies?: number;
  error?: string;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function kvSet(key: string, value: unknown): Promise<void> {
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

/** 拼接完整 URL：baseUrl 去掉尾部斜杠，path 去掉首部斜杠 */
export function buildRemoteUrl(baseUrl: string, path: string): string {
  const base = baseUrl.trim().replace(/\/+$/, '');
  const p = path.trim().replace(/^\/+/, '');
  return p ? `${base}/${p}` : base;
}

/** 从 URL 推断文件名（去掉查询串） */
export function fileNameOf(url: string): string {
  const clean = url.split('?')[0].split('#')[0];
  const seg = clean.split('/').filter(Boolean).pop();
  return seg || 'remote_capture.pcap';
}

/** 校验配置是否可用，返回错误文案（null 表示通过） */
export function validateSource(s: Pick<RemoteSource, 'baseUrl' | 'path'>): string | null {
  const base = s.baseUrl.trim();
  if (!base) return '请填写服务器地址';
  if (!/^https?:\/\//i.test(base)) return '服务器地址需以 http:// 或 https:// 开头';
  try {
    new URL(base);
  } catch {
    return '服务器地址格式不正确';
  }
  if (!s.path.trim()) return '请填写抓包文件路径';
  return null;
}

/** 读取全部远端抓包源配置 */
export async function loadRemoteSources(): Promise<RemoteSource[]> {
  try {
    return (await kvGet<RemoteSource[]>(KEY_SOURCES)) ?? [];
  } catch (e) {
    console.warn('[remote-source] load sources failed', e);
    return [];
  }
}

/** 覆盖保存全部远端抓包源配置 */
export async function saveRemoteSources(list: RemoteSource[]): Promise<void> {
  await kvSet(KEY_SOURCES, list);
}

/** 读取拉取记录（新的在前） */
export async function loadRemoteHistory(): Promise<RemoteHistoryEntry[]> {
  try {
    return (await kvGet<RemoteHistoryEntry[]>(KEY_HISTORY)) ?? [];
  } catch (e) {
    console.warn('[remote-source] load history failed', e);
    return [];
  }
}

/** 追加一条拉取记录，超出上限截断 */
export async function appendRemoteHistory(entry: RemoteHistoryEntry): Promise<RemoteHistoryEntry[]> {
  const list = await loadRemoteHistory();
  const next = [entry, ...list].slice(0, HISTORY_MAX);
  await kvSet(KEY_HISTORY, next);
  return next;
}

/** 清空拉取记录 */
export async function clearRemoteHistory(): Promise<void> {
  await kvSet(KEY_HISTORY, []);
}

/** 生成配置 id */
export function newSourceId(): string {
  return `rs_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
}
