// ============ 远端抓包拉取：HTTP Range 流式读取 → 复用流式索引链路 ============
// 浏览器不能建 SCP/SSH 连接，远端取数走 HTTP(S) 直链。这里把远端 URL 包装成
// 与本地大文件一致的 FsaFileHandle 形状（getFile + slice），交给 parseFileStreaming，
// 从而复用「分块扫描建索引 + 按需读盘」的既有能力，几十 GB 文件也不会整载内存。

import type { FsaFileHandle } from './pcap-index';

/** 单次 Range 请求的块大小：与流式索引的 32MB 分块对齐 */
const CHUNK = 32 * 1024 * 1024;

/** 远端文件元信息 */
export interface RemoteMeta {
  size: number;
  /** 服务端是否支持 Range（Accept-Ranges: bytes 或 206 响应） */
  rangeSupported: boolean;
  contentType: string | null;
}

/**
 * 探测远端文件：优先 HEAD 取 Content-Length 与 Accept-Ranges；
 * 部分静态服务不支持 HEAD，回退为 Range: bytes=0-0 的 GET 探测。
 */
export async function probeRemote(url: string, signal?: AbortSignal): Promise<RemoteMeta> {
  try {
    const head = await fetch(url, { method: 'HEAD', signal });
    if (head.ok) {
      const len = Number(head.headers.get('content-length') ?? 0);
      const ar = (head.headers.get('accept-ranges') ?? '').toLowerCase();
      if (len > 0) {
        return {
          size: len,
          rangeSupported: ar.includes('bytes'),
          contentType: head.headers.get('content-type'),
        };
      }
    }
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    // HEAD 失败继续用 Range 探测
  }
  const res = await fetch(url, { headers: { Range: 'bytes=0-0' }, signal });
  if (!res.ok && res.status !== 206) {
    throw new Error(`远端文件不可访问（HTTP ${res.status}）`);
  }
  const cr = res.headers.get('content-range'); // bytes 0-0/12345
  const total = cr ? Number(cr.split('/')[1]) : Number(res.headers.get('content-length') ?? 0);
  return {
    size: Number.isFinite(total) ? total : 0,
    rangeSupported: res.status === 206,
    contentType: res.headers.get('content-type'),
  };
}

/** 读取远端指定区间；服务端不支持 Range 时整文件下载后切片 */
async function readRange(url: string, start: number, end: number, signal?: AbortSignal): Promise<Uint8Array> {
  const res = await fetch(url, { headers: { Range: `bytes=${start}-${end}` }, signal });
  if (res.status === 206) {
    return new Uint8Array(await res.arrayBuffer());
  }
  if (!res.ok) throw new Error(`拉取失败（HTTP ${res.status}）`);
  // 服务端忽略 Range 返回 200 全量：整载后切片（仅小文件可接受）
  const all = new Uint8Array(await res.arrayBuffer());
  return all.subarray(start, Math.min(end + 1, all.length));
}

/**
 * 把远端 URL 包装成流式索引可用的文件句柄。
 * getFile() 返回带 size 与 slice() 的类 File 对象，slice 内部按 Range 拉取。
 */
export function makeRemoteHandle(url: string, size: number, signal?: AbortSignal): FsaFileHandle {
  const slice = (start: number, end: number) => ({
    arrayBuffer: async (): Promise<ArrayBuffer> => {
      const bytes = await readRange(url, start, Math.max(start, end - 1), signal);
      // 拷贝为独立 ArrayBuffer，避免 subarray 视图共享底层缓冲
      return bytes.slice().buffer as ArrayBuffer;
    },
  });
  const file = {
    size,
    name: url.split('?')[0].split('/').pop() || 'remote_capture.pcap',
    slice,
  };
  return { getFile: async () => file } as unknown as FsaFileHandle;
}

/** 分块拉取进度回调 */
export type PullProgress = (p: { bytesRead: number; totalBytes: number }) => void;

/**
 * 预拉取校验：确认远端可访问且是 pcap 文件（读前 4 字节判断魔数）。
 * 返回文件大小；失败抛错。
 */
export async function verifyRemotePcap(url: string, signal?: AbortSignal): Promise<number> {
  const meta = await probeRemote(url, signal);
  if (!meta.size) throw new Error('无法获取远端文件大小，请确认地址可访问');
  const head = await readRange(url, 0, 3, signal);
  if (head.length < 4) throw new Error('远端文件内容为空或读取失败');
  const magic = (head[0] | (head[1] << 8) | (head[2] << 16) | (head[3] << 24)) >>> 0;
  // 经典 pcap 四种魔数（微秒/纳秒 × 小端/大端）：0xa1b2c3d4 / 0xd4c3b2a1 / 0xa1b23c4d / 0x4d3cb2a1；
  // pcapng：0x0a0d0d0a。纳秒精度是 tcpdump/Wireshark 的常规可选项，漏判会让合法抓包被拒收。
  const ok =
    magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 ||
    magic === 0xa1b23c4d || magic === 0x4d3cb2a1 ||
    magic === 0x0a0d0d0a;
  if (!ok) throw new Error('远端文件不是 pcap / pcapng 格式');
  return meta.size;
}

export { CHUNK };
