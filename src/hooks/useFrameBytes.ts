// ============ 按需取某一帧的原始 pcap 字节（内存同步 / 流式读盘同一入口）============
// 悬停速览与放大详情都要拿整帧字节做 hex dump，但会话有三种源：单文件内存 ArrayBuffer、
// 多文件拼接（按 sourceFileId 路由）、超大文件夹/句柄流式（必须异步读盘）。
// ContextInspector 此前把这套分支写在了组件里，这里抽成共享 hook 供四处复用。
// 注意：返回的是含 Radiotap/Prism 头的整帧捕获数据，802.11 头起点由 dot11Start() 判定。
import { useEffect, useState } from 'react';
import {
  frameReader,
  frameReaderAsync,
  frameReaderMulti,
  useAnalysis,
  type AppState,
} from '@/lib/analysis-store';
import { isStreamingSession } from '@/lib/multi-file';
import { getFrameBytes } from '@/lib/pcap-parser';
import type { PcapFrame } from '@/types/pcap';

export type FrameBytesStatus = 'idle' | 'loading' | 'ready' | 'unavailable';

export interface FrameBytesState {
  status: FrameBytesStatus;
  bytes: Uint8Array | null;
}

/** 同步链路：内存源直接切片，多文件源按 sourceFileId 路由到对应文件 */
function readSync(state: AppState, f: PcapFrame): Uint8Array | null {
  if (state.sourceFiles.length > 0) return frameReaderMulti(state.sourceFiles)(f);
  if (state.source) return getFrameBytes(state.source, f);
  return null;
}

/**
 * 取指定帧的原始字节。index 变化时自动重取；流式会话走 frameReaderAsync 并按
 * cancelled 守卫丢弃过期结果（快速划过多个芯片时不会串帧）。
 * index 传 undefined/null 表示不取（返回 idle），可用于「悬停才加载」。
 */
export function useFrameBytes(index: number | null | undefined): FrameBytesState {
  const { state } = useAnalysis();
  const [res, setRes] = useState<FrameBytesState>({ status: 'idle', bytes: null });

  useEffect(() => {
    if (index === null || index === undefined) {
      setRes({ status: 'idle', bytes: null });
      return;
    }
    const f = state.byIdx.get(index);
    if (!f) {
      // 帧不在当前索引预算内（超大抓包只索引了一部分），如实标记而不是空白
      setRes({ status: 'unavailable', bytes: null });
      return;
    }
    // 优先复用扫描阶段已缓存的字节，避免重复读盘
    const cached = !isStreamingSession(state) ? readSync(state, f) : null;
    if (cached && cached.length) {
      setRes({ status: 'ready', bytes: cached });
      return;
    }
    if (!isStreamingSession(state)) {
      // 内存模式取不到就是真取不到（如 source 已被释放）
      setRes({ status: cached ? 'ready' : 'unavailable', bytes: cached ?? null });
      return;
    }
    let cancelled = false;
    const reader = frameReaderAsync(state);
    if (!reader) {
      setRes({ status: 'unavailable', bytes: null });
      return;
    }
    setRes({ status: 'loading', bytes: null });
    void (async () => {
      try {
        const bytes = await reader(f);
        if (cancelled) return;
        setRes(bytes && bytes.length ? { status: 'ready', bytes } : { status: 'unavailable', bytes: null });
      } catch (e) {
        if (import.meta.env.DEV) console.warn('[useFrameBytes] 流式读帧失败', index, e);
        if (!cancelled) setRes({ status: 'unavailable', bytes: null });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [index, state, state.byIdx]);

  return res;
}

/** 同步版：调用方已在渲染路径上拿到 state 时使用（非流式会话） */
export function frameBytesSync(state: AppState, f: PcapFrame): Uint8Array | null {
  return readSync(state, f);
}
