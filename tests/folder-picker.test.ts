// ============ 目录选择：递归收集抓包文件 + 取消/不支持/被拦截分支 ============
// 原生目录选择框无法在自动化里点击，但「选中目录后到底取到哪些文件」「被拦截时是否还能回退」
// 是这次修复的核心，这里用假的 FileSystemDirectoryHandle 复刻浏览器结构。
import { afterEach, describe, expect, it } from 'vitest';
import { folderNameFromFiles, pickPcapFolder, supportsFolderPicker, blockedReasonOf } from '@/lib/folder-picker';

type Handle = { kind: 'file'; name: string; getFile: () => Promise<File> } | {
  kind: 'directory';
  name: string;
  entries: () => AsyncIterableIterator<[string, Handle]>;
  queryPermission?: () => Promise<'granted' | 'denied' | 'prompt'>;
  requestPermission?: () => Promise<'granted' | 'denied' | 'prompt'>;
};

function fileHandle(name: string): Handle {
  return { kind: 'file', name, getFile: async () => new File([new Uint8Array([1, 2, 3])], name) };
}

function dirHandle(name: string, children: Handle[]): Handle {
  return {
    kind: 'directory',
    name,
    entries: async function* () {
      for (const c of children) yield [c.name, c] as [string, Handle];
    },
  };
}

/** 安装假的 window.showDirectoryPicker，返回被调用次数 */
function stubPicker(impl: () => Promise<Handle>): { calls: () => number } {
  let n = 0;
  (globalThis as unknown as { window: unknown }).window = {
    showDirectoryPicker: async () => {
      n++;
      return impl();
    },
  };
  return { calls: () => n };
}

afterEach(() => {
  delete (globalThis as unknown as { window?: unknown }).window;
});

describe('pickPcapFolder', () => {
  it('递归收集子目录下的抓包，忽略非抓包文件', async () => {
    const root = dirHandle('captures', [
      fileHandle('a.pcap'),
      fileHandle('notes.txt'),
      dirHandle('sub', [
        fileHandle('b.pcapng'),
        fileHandle('readme.md'),
        dirHandle('deep', [fileHandle('c.cap'), fileHandle('d.pcap.gz')]),
      ]),
    ]);
    const picker = stubPicker(async () => root);

    const r = await pickPcapFolder();
    expect(picker.calls()).toBe(1);
    expect(r.status).toBe('picked');
    if (r.status !== 'picked') return;
    expect(r.name).toBe('captures');
    expect(r.files.map((f) => f.name).sort()).toEqual(['a.pcap', 'b.pcapng', 'c.cap']);
  });

  it('用户取消选择时返回 cancelled，不抛错', async () => {
    stubPicker(async () => {
      throw new DOMException('用户取消', 'AbortError');
    });
    const r = await pickPcapFolder();
    expect(r.status).toBe('cancelled');
  });

  it('浏览器不支持目录选择器时返回 unsupported，交由调用方降级', async () => {
    delete (globalThis as unknown as { window?: unknown }).window;
    expect(supportsFolderPicker()).toBe(false);
    const r = await pickPcapFolder();
    expect(r.status).toBe('unsupported');
  });

  it('空目录返回 picked 且文件列表为空（由调用方提示无抓包）', async () => {
    stubPicker(async () => dirHandle('empty', []));
    const r = await pickPcapFolder();
    expect(r.status).toBe('picked');
    if (r.status === 'picked') expect(r.files).toHaveLength(0);
  });

  // 以下三条对应线上真实故障：嵌入式 iframe 里 showDirectoryPicker 直接抛 SecurityError，
  // 旧实现把它归成 cancelled，调用方随即 return，用户点按钮毫无反应也没有任何提示。
  it('嵌入式框架拦截时返回 blocked（不是 cancelled），调用方可回退并说明原因', async () => {
    stubPicker(async () => {
      throw new DOMException('Cross origin sub frames aren\'t allowed to show a file picker.', 'SecurityError');
    });
    const r = await pickPcapFolder();
    expect(r.status).toBe('blocked');
    if (r.status === 'blocked') expect(r.reason).toContain('安全策略');
  });

  it('缺少用户激活/权限被拒（NotAllowedError）返回 blocked', async () => {
    stubPicker(async () => {
      throw new DOMException('需要用户手势', 'NotAllowedError');
    });
    const r = await pickPcapFolder();
    expect(r.status).toBe('blocked');
  });

  it('目录读取权限被拒时返回 blocked，不静默当作取消', async () => {
    const root = dirHandle('locked', [fileHandle('a.pcap')]);
    root.queryPermission = async () => 'prompt';
    root.requestPermission = async () => 'denied';
    stubPicker(async () => root);
    const r = await pickPcapFolder();
    expect(r.status).toBe('blocked');
    if (r.status === 'blocked') expect(r.reason).toContain('读取权限');
  });

  it('目录枚举中途抛错时返回 blocked 并带可读原因', async () => {
    stubPicker(async () => ({
      kind: 'directory',
      name: 'broken',
      entries: async function* () {
        throw new Error('磁盘读取失败');
      },
    }));
    const r = await pickPcapFolder();
    expect(r.status).toBe('blocked');
    if (r.status === 'blocked') expect(r.reason).toContain('磁盘读取失败');
  });
});

describe('blockedReasonOf', () => {
  it('AbortError 视为用户取消（返回 null）', () => {
    expect(blockedReasonOf(new DOMException('x', 'AbortError'))).toBeNull();
  });

  it('未知异常给出兜底原因，绝不返回 null 冒充取消', () => {
    expect(blockedReasonOf(new Error('boom'))).toContain('boom');
    expect(blockedReasonOf(undefined)).toBe('目录选择器不可用');
  });
});

describe('folderNameFromFiles', () => {
  it('从 webkitRelativePath 提取顶层目录名（input 回退通道拿不到目录名）', () => {
    expect(folderNameFromFiles([
      { name: 'a.pcap', webkitRelativePath: 'captures/a.pcap' },
      { name: 'b.pcap', webkitRelativePath: 'captures/sub/b.pcap' },
    ])).toBe('captures');
  });

  it('没有相对路径时用兜底文案，不返回空字符串', () => {
    expect(folderNameFromFiles([{ name: 'a.pcap' }])).toBe('所选文件夹');
  });
});
