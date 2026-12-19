// ============ 文件夹选择：优先 File System Access 真目录选择器 ============
// 历史实现用 <input webkitdirectory> 隐藏 input：该属性一旦没被浏览器认下，
// 弹出来就是普通文件选择框，用户只能在文件夹里逐个挑文件，与「选择文件夹」的功能定义不符。
// 这里改用 showDirectoryPicker() —— 系统级目录选择框，选中目录后自己递归枚举出全部抓包，
// 只有浏览器不支持该 API 时才回退到 webkitdirectory input（调用方负责回退）。
//
// 关键教训：showDirectoryPicker 在「被嵌在别的页面里的 iframe」「非安全上下文」「权限被拒」时
// 会抛 SecurityError / NotAllowedError。早期实现把除 AbortError 外的一切异常都当成「用户取消」，
// 结果点按钮既不弹框、也无任何提示——看起来就是「按钮坏了」。现在必须把「取消」与「被拦截」分开。

/** 抓包文件扩展名（与 DropZone 的 ACCEPT_EXT 同口径） */
const PCAP_RE = /\.(pcap|pcapng|cap|dmp)$/i;

type PermissionStateLike = 'granted' | 'denied' | 'prompt';

interface FsFileHandle {
  kind: 'file';
  name: string;
  getFile(): Promise<File>;
}

interface FsDirHandle {
  kind: 'directory';
  name: string;
  entries(): AsyncIterableIterator<[string, FsFileHandle | FsDirHandle]>;
  queryPermission?(opts: { mode: 'read' }): Promise<PermissionStateLike>;
  requestPermission?(opts: { mode: 'read' }): Promise<PermissionStateLike>;
}

/** 选择结果：区分「已选到」「浏览器不支持」「用户取消」「被环境拦截」 */
export type FolderPickResult =
  | { status: 'picked'; name: string; files: File[] }
  | { status: 'unsupported' }
  | { status: 'cancelled' }
  /** 选择器存在但打不开：嵌入式 iframe 的安全策略、权限被拒、目录 API 不可用等 */
  | { status: 'blocked'; reason: string };

/** 当前浏览器是否支持系统级目录选择 */
export function supportsFolderPicker(): boolean {
  return typeof window !== 'undefined' && 'showDirectoryPicker' in window;
}

/**
 * 把 showDirectoryPicker 抛出的异常归类。
 * 返回 null 表示「用户主动取消」，其余情况返回可读原因——调用方据此回退并提示，
 * 绝不能把被拦截伪装成取消（那正是这个功能此前完全无反应的原因）。
 */
export function blockedReasonOf(e: unknown): string | null {
  const err = (e ?? null) as { name?: string; message?: string } | null;
  const name = err?.name ?? '';
  if (name === 'AbortError') return null;
  if (name === 'SecurityError') return '当前页面被嵌在其他框架里，系统目录选择器被安全策略拦截';
  if (name === 'NotAllowedError') return '浏览器或系统拒绝了目录访问权限';
  if (name === 'InvalidStateError') return '目录选择器需要一次直接的用户点击才能打开';
  if (name === 'TypeError') return '系统目录选择框在此环境无法打开（嵌入式页面或浏览器限制）';
  if (err?.message) return `目录选择器不可用（${err.message}）`;
  return '目录选择器不可用';
}

/** 递归收集目录下所有抓包文件（含子目录） */
async function collectPcapFiles(dir: FsDirHandle, out: File[]): Promise<void> {
  for await (const [, handle] of dir.entries()) {
    if (handle.kind === 'file') {
      if (PCAP_RE.test(handle.name)) out.push(await handle.getFile());
    } else {
      await collectPcapFiles(handle, out);
    }
  }
}

/**
 * 从文件列表推算用户选的目录名：input 回退通道靠 webkitRelativePath（"目录/子目录/a.pcap"），
 * 没有该字段时用兜底文案，绝不显示空白目录名。
 */
export function folderNameFromFiles(
  files: Array<{ webkitRelativePath?: string; name?: string }>,
  fallback = '所选文件夹',
): string {
  for (const f of files) {
    const rel = f?.webkitRelativePath ?? '';
    if (rel.includes('/')) {
      const top = rel.split('/')[0];
      if (top) return top;
    }
  }
  return fallback;
}

/** 会话 id 只在安全上下文可用：读取失败时返回 undefined，不能因此让整个选择器打不开 */
function safeSessionId(): string | undefined {
  try {
    const c = globalThis.crypto as Crypto | undefined;
    return c?.randomUUID?.();
  } catch {
    return undefined;
  }
}

/**
 * 弹出系统目录选择器，返回目录名与该目录下全部抓包文件。
 * 用户取消（AbortError）返回 cancelled；被环境拦截返回 blocked（调用方回退到 input）。
 */
export async function pickPcapFolder(): Promise<FolderPickResult> {
  if (!supportsFolderPicker()) return { status: 'unsupported' };

  let root: FsDirHandle;
  try {
    root = await (
      window as unknown as {
        showDirectoryPicker: (o?: { id?: string; mode?: 'read' }) => Promise<FsDirHandle>;
      }
    ).showDirectoryPicker({ id: safeSessionId(), mode: 'read' });
  } catch (e) {
    const reason = blockedReasonOf(e);
    if (import.meta.env.DEV) {
      // 上下文一并记下来：同样的异常名在「顶层标签页」与「嵌入式 iframe」里含义完全不同
      console.info('[folder-picker] 目录选择未完成：', (e as Error)?.name, '→', reason ?? '用户取消', {
        顶层页面: typeof window !== 'undefined' && window.top === window.self,
        安全上下文: typeof window !== 'undefined' && window.isSecureContext,
      });
    }
    return reason ? { status: 'blocked', reason } : { status: 'cancelled' };
  }

  // 部分浏览器首次授权后仍需显式请求读权限
  if (root.queryPermission) {
    const state = await root.queryPermission({ mode: 'read' });
    if (state !== 'granted' && root.requestPermission) {
      const asked = await root.requestPermission({ mode: 'read' });
      if (asked !== 'granted') return { status: 'blocked', reason: '没有获得该目录的读取权限' };
    }
  }

  if (typeof root.entries !== 'function') {
    return { status: 'blocked', reason: '当前浏览器的目录读取接口不可用' };
  }

  const files: File[] = [];
  try {
    await collectPcapFiles(root, files);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (import.meta.env.DEV) console.warn('[folder-picker] 目录枚举失败', e);
    return { status: 'blocked', reason: `目录内容读取失败（${msg}）` };
  }
  if (import.meta.env.DEV) console.info('[folder-picker] 目录', root.name, '内抓到抓包文件', files.length, '个');
  return { status: 'picked', name: root.name, files };
}
