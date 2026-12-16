// ============ 结果输出目录：目录句柄持久化 + ZIP 直写 ============
// 浏览器无法像桌面应用那样保存任意文件系统路径；这里用 File System Access API 的
// 目录句柄作为「路径」载体：句柄本身存入 IndexedDB，下次启动读取并申请权限后即可延续。

const DB_NAME = 'packetscope-settings';
const STORE = 'kv';
const KEY_DIR = 'backupDirHandle';
const KEY_NAME = 'backupDirName';

// File System Access API 在部分 TS DOM 库版本中缺失声明，这里补齐最小类型
type FsaPermissionResult = 'granted' | 'denied' | 'prompt';
interface FsaPermissionsDef {
  mode: 'read' | 'readwrite';
}
interface FileSystemWritableLike {
  write(data: Blob): Promise<void>;
  close(): Promise<void>;
}
interface FileSystemFileHandleLike {
  createWritable(): Promise<FileSystemWritableLike>;
}
interface FileSystemDirectoryHandleLike {
  readonly name: string;
  getFileHandle(name: string, opts?: { create?: boolean }): Promise<FileSystemFileHandleLike>;
  getDirectoryHandle(name: string, opts?: { create?: boolean }): Promise<FileSystemDirectoryHandleLike>;
  queryPermission(opts?: FsaPermissionsDef): Promise<FsaPermissionResult>;
  requestPermission(opts?: FsaPermissionsDef): Promise<FsaPermissionResult>;
}
declare global {
  interface Window {
    showDirectoryPicker?: (opts?: { id?: string; mode?: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandleLike>;
  }
}

let dirHandle: FileSystemDirectoryHandleLike | null = null;
let dirName: string | null = null;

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

/** 是否支持选择本地结果输出目录 */
export function supportsBackupDir(): boolean {
  return typeof window !== 'undefined' && 'showDirectoryPicker' in window;
}

/** 当前已配置的结果输出目录显示名（未配置为 null） */
export function getBackupDirName(): string | null {
  return dirName;
}

/** 启动时调用：从 IndexedDB 恢复上次选择的结果输出目录（权限需首次写入前再确认） */
export async function loadBackupDir(): Promise<void> {
  try {
    const h = await kvGet<FileSystemDirectoryHandleLike>(KEY_DIR);
    const n = await kvGet<string>(KEY_NAME);
    if (h) {
      dirHandle = h;
      dirName = n ?? h.name;
      console.info('[backup-store] 已恢复结果输出目录:', dirName);
    }
  } catch (e) {
    console.warn('[backup-store] restore failed', e);
  }
}

/** 用户点击「结果输出目录」：弹出目录选择器并持久化句柄 */
export async function pickBackupDir(): Promise<string | null> {
  if (!supportsBackupDir()) return null;
  const h = await window.showDirectoryPicker!({ id: 'packetscope-backup', mode: 'readwrite' });
  dirHandle = h;
  dirName = h.name;
  await kvSet(KEY_DIR, h);
  await kvSet(KEY_NAME, h.name);
  return h.name;
}

/** 已配置的结果输出目录名；未配置时尝试从 IndexedDB 恢复（供组件挂载后同步显示名） */
export async function ensureBackupDirLoaded(): Promise<string | null> {
  if (!dirHandle) await loadBackupDir();
  return dirName;
}

/** 清除结果输出目录设置 */
export async function clearBackupDir(): Promise<void> {
  dirHandle = null;
  dirName = null;
  await kvDel(KEY_DIR);
  await kvDel(KEY_NAME);
}

/** 恢复的句柄在跨会话后需要重新授权；静默检查，失败则弹窗请求 */
async function ensurePermission(h: FileSystemDirectoryHandleLike): Promise<boolean> {
  const opts: FsaPermissionsDef = { mode: 'readwrite' };
  if ((await h.queryPermission(opts)) === 'granted') return true;
  if ((await h.requestPermission(opts)) === 'granted') return true;
  return false;
}

type FileSystemPermissionsDef = { mode: 'read' | 'readwrite' };

/**
 * 把 ZIP 写入结果输出目录；同名文件自动追加序号避免覆盖。
 * 成功返回文件名；未配置目录或权限被拒返回 null（调用方回退浏览器下载）。
 */
export async function saveBackupZip(zip: Blob, name: string): Promise<string | null> {
  if (!dirHandle) return null;
  if (!(await ensurePermission(dirHandle))) {
    // 权限被拒视为设置失效，清掉避免每次导出都弹权限
    await clearBackupDir();
    return null;
  }
  const dot = name.lastIndexOf('.');
  const suffixed = (i: number) =>
    dot > 0 ? `${name.slice(0, dot)}(${i})${name.slice(dot)}` : `${name}(${i})`;
  let target = name;
  try {
    // 不带 create 探测同名文件：存在则返回句柄（换序号），NotFoundError 表示名称可用
    for (let i = 1; ; i++) {
      try {
        await dirHandle.getFileHandle(target);
        target = suffixed(i);
        if (i > 50) return null;
      } catch (e) {
        if ((e as DOMException)?.name === 'NotAllowedError') {
          await clearBackupDir();
          return null;
        }
        break;
      }
    }
    const fh = await dirHandle.getFileHandle(target, { create: true });
    const w = await fh.createWritable();
    await w.write(zip);
    await w.close();
    return target;
  } catch (e) {
    console.error('[backup-store] write failed', e);
    return null;
  }
}

/**
 * 按相对路径写入结果输出目录（逐级创建子目录），用于「每源文件分析根目录树」归档。
 * relPath 形如 `demo_20260101-120000/slices/xxx.pcap`；成功返回完整相对路径，失败返回 null。
 */
export async function saveBackupFile(relPath: string, blob: Blob): Promise<string | null> {
  if (!dirHandle) return null;
  if (!(await ensurePermission(dirHandle))) {
    await clearBackupDir();
    return null;
  }
  const parts = relPath.split('/').filter(Boolean);
  if (!parts.length) return null;
  const fileName = parts.pop()!;
  try {
    let dir = dirHandle;
    for (const seg of parts) dir = await dir.getDirectoryHandle(seg, { create: true });
    const fh = await dir.getFileHandle(fileName, { create: true });
    const w = await fh.createWritable();
    await w.write(blob);
    await w.close();
    return relPath;
  } catch (e) {
    console.error('[backup-store] write file failed', e);
    return null;
  }
}
