// ============ 目录选择：递归收集抓包文件 + 取消/不支持分支 ============
// 原生目录选择框无法在自动化里点击，但「选中目录后到底取到哪些文件」是修复的核心，
// 这里用假的 FileSystemDirectoryHandle 复刻浏览器结构来验证递归、过滤与取消语义。
import { afterEach, describe, expect, it } from 'vitest';
import { pickPcapFolder, supportsFolderPicker } from '@/lib/folder-picker';

type Handle = { kind: 'file'; name: string; getFile: () => Promise<File> } | {
  kind: 'directory';
  name: string;
  entries: () => AsyncIterableIterator<[string, Handle]>;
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
});
