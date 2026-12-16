// ============ Web Worker：pcap 解析 + 流聚合 + 异常检测（纯函数管线）============
/// <reference lib="webworker" />
import { analyzePcap } from './pcap-parser';

interface Req { id: number; buf: ArrayBuffer; fileName: string; fileSize: number }

self.onmessage = (ev: MessageEvent<Req>) => {
  const { id, buf, fileName, fileSize } = ev.data;
  try {
    const summary = analyzePcap(buf, fileName, fileSize);
    (self as unknown as Worker).postMessage({ id, summary });
  } catch (e) {
    (self as unknown as Worker).postMessage({ id, error: e instanceof Error ? e.message : String(e) });
  }
};
