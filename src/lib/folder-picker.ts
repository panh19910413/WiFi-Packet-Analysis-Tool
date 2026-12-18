// ============ 文件夹选择：优先 File System Access 真目录选择器 ============
// 历史实现用 <input webkitdirectory> 隐藏 input：该属性一旦没被浏览器认下，
// 弹出来就是普通文件选择框，用户只能在文件夹里逐个挑文件，与「选择文件夹」的功能定义不符。
// 这里改用 showDirectoryPicker() —— 系统级目录选择框，选中目录后自己递归枚举出全部抓包，
// 只有浏览器不支持该 API 时才回退到 webkitdirectory input（调用方负责回退）。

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

/** 选择结果：区分「已选到」「浏览器不支持」「用户取消」，避免取消后被误当成不支持再弹一次框 */
export type FolderPickResult =
  | { status: 'picked'; name: string; files: File[] }
  | { status: 'unsupported' }
  | { status: 'cancelled' };

/** 当前浏览器是否支持系统级目录选择 */
export function supportsFolderPicker(): boolean {
  return typeof window !== 'undefined' && 'showDirectoryPicker' in window;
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
 * 弹出系统目录选择器，返回目录名与该目录下全部抓包文件。
 * 用户取消（AbortError）返回 cancelled，不抛错、不打扰。
 */
export async function pickPcapFolder(): Promise<FolderPickResult> {
  if (!supportsFolderPicker()) return { status: 'unsupported' };

  let root: FsDirHandle;
  try {
    root = await (
      window as unknown as { showDirectoryPicker: (o?: unknown) => Promise<FsDirHandle> }
    ).showDirectoryPicker({ id: 'packetscope-folder', mode: 'read' });
  } catch (e) {
    if (import.meta.env.DEV) console.info('[folder-picker] 目录选择未完成：', (e as Error)?.name);
    // AbortError = 用户取消；其他异常（权限被拒等）按取消处理，让用户留在原界面
    return { status: 'cancelled' };
  }

  // 部分浏览器首次授权后仍需显式请求读权限
  if (root.queryPermission) {
    const state = await root.queryPermission({ mode: 'read' });
    if (state !== 'granted' && root.requestPermission) {
      const asked = await root.requestPermission({ mode: 'read' });
      if (asked !== 'granted') return { status: 'cancelled' };
    }
  }

  const files: File[] = [];
  await collectPcapFiles(root, files);
  if (import.meta.env.DEV) console.info('[folder-picker] 目录', root.name, '内抓到抓包文件', files.length, '个');
  return { status: 'picked', name: root.name, files };
}
