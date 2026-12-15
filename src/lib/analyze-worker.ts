// ============ 分析管线 Worker 封装：大文件解析不阻塞主线程 ============
import type { AnalysisSummary } from '@/types/pcap';
import { analyzePcap } from './pcap-parser';
import AnalyzeWorker from './analyze.worker?worker';

let worker: Worker | null = null;
let seq = 0;
const pending = new Map<number, { resolve: (s: AnalysisSummary) => void; reject: (e: unknown) => void }>();

function getWorker(): Worker | null {
  if (typeof window === 'undefined') return null; // Node 回归环境无 Worker，走同步回退
  if (!worker) {
    try {
      worker = new AnalyzeWorker();
      worker.onmessage = (ev: MessageEvent<{ id: number; summary?: AnalysisSummary; error?: string }>) => {
        const p = pending.get(ev.data.id);
        if (!p) return;
        pending.delete(ev.data.id);
        if (ev.data.error) p.reject(new Error(ev.data.error));
        else if (ev.data.summary) p.resolve(ev.data.summary);
      };
      worker.onerror = () => {
        // Worker 崩溃：全部在途任务转同步回退，并丢弃实例待下次重建
        for (const [, p] of pending) p.reject(new Error('WORKER_FALLBACK'));
        pending.clear();
        worker = null;
      };
    } catch {
      worker = null;
    }
  }
  return worker;
}

/** 异步分析 pcap：优先 Worker；不可用或失败时同步回退（保证功能不因环境降级而中断） */
export function analyzePcapAsync(buf: ArrayBuffer, fileName: string, fileSize: number): Promise<AnalysisSummary> {
  const w = getWorker();
  if (!w) return Promise.resolve(analyzePcap(buf, fileName, fileSize));
  return new Promise<AnalysisSummary>((resolve, reject) => {
    const id = ++seq;
    pending.set(id, {
      resolve,
      reject: (e) => {
        if (e instanceof Error && e.message === 'WORKER_FALLBACK') resolve(analyzePcap(buf, fileName, fileSize));
        else reject(e);
      },
    });
    // 不使用 transfer：主线程需保留原 buffer 用于后续解密/帧回读（transfer 会 detach 主线程副本）
    w.postMessage({ id, buf, fileName, fileSize });
  });
}
