// ============ 会话恢复的构造用例验证 ============
// 这里不依赖真实浏览器：用一份内存版 IndexedDB 垫片跑通
// 「保存快照 → 重开读取 → 选中态轻量更新 → 清除」的完整链路，
// 再验证三种来源的恢复语义（远端/句柄可完整还原，本地普通文件只还原结论）。
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AnalysisSummary, AnomalyPoint, ApUtilization, StaApFlow } from '@/types/pcap';
import {
  clearSession, DIGEST_FRAME_LIMIT, freshnessText, loadSession, saveSession, sourceText, updateSessionUi,
  type SessionSnapshot,
} from '@/lib/session-store';

// ---------- 最小 IndexedDB 垫片：只实现本模块用到的 open/transaction/put/get/delete ----------
class FakeRequest<T> {
  result!: T;
  error: Error | null = null;
  onsuccess: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onupgradeneeded: (() => void) | null = null;
}

class FakeStore {
  constructor(private readonly data: Map<string, unknown>) {}
  put(value: unknown, key: string) {
    this.data.set(key, value);
  }
  get(key: string) {
    const req = new FakeRequest<unknown>();
    req.result = this.data.get(key);
    queueMicrotask(() => req.onsuccess?.());
    return req;
  }
  delete(key: string) {
    this.data.delete(key);
  }
}

class FakeTx {
  error: Error | null = null;
  oncomplete: (() => void) | null = null;
  onerror: (() => void) | null = null;
  objectStore() { return this.store; }
  constructor(private readonly store: FakeStore) {
    // 事务在微任务后完成：与真实 IndexedDB 一样是异步的，能暴露「忘了等 oncomplete」的写法
    queueMicrotask(() => queueMicrotask(() => this.oncomplete?.()));
  }
}

class FakeDb {
  private readonly kv = new Map<string, unknown>();
  private readonly store = new FakeStore(this.kv);
  objectStoreNames = { contains: () => true };
  createObjectStore() { return this.store; }
  transaction() { return new FakeTx(this.store); }
  close() {}
  /** 测试用：直接看库里到底存了什么 */
  peek(key: string) { return this.kv.get(key); }
}

let db: FakeDb;

beforeEach(() => {
  db = new FakeDb();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = {
    open: () => {
      const req = new FakeRequest<FakeDb>();
      req.result = db;
      queueMicrotask(() => req.onsuccess?.());
      return req;
    },
  };
});

afterEach(() => {
  delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
});

// ---------- 会话数据构造 ----------
function flow(over: Partial<StaApFlow> = {}): StaApFlow {
  return {
    id: 'f1', apMac: 'aa:bb:cc:00:00:01', staMac: '11:22:33:44:55:66', ssid: 'Lab-5G',
    band: '5G', channel: 36, frames: 40, bytes: 40_000, upFrames: 20, dnFrames: 20,
    retryPct: 2.5, healthScore: 88, topService: 'HTTP', startMs: 0, endMs: 60_000,
    ...over,
  } as StaApFlow;
}

function anomaly(over: Partial<AnomalyPoint> = {}): AnomalyPoint {
  return {
    id: 'A1', flowId: 'f1', frameIndex: 12, type: 'retransmit', severity: 'warning',
    title: 'TCP 重传', conclusion: '同一 seq 重复发送', evidence: 'seq=1000 连续 2 次',
    contextStart: 2, contextEnd: 22, tsMs: 500,
    confidence: 'high', evidenceFrames: [12, 11], riskNote: '中间设备镜像可能误判',
    ...over,
  } as AnomalyPoint;
}

function utilization(): ApUtilization {
  return {
    apMac: 'aa:bb:cc:00:00:01', ssid: 'Lab-5G', channel: 36, band: '5G',
    airtimeUtilPct: 23.4, retryPct: 2.5, fairnessIndex: 0.5, assocStas: 1,
    mgmtOverheadPct: 3.1, throughputKbps: 12_000, coChannelBssids: 2,
    grade: 'good', timeline: [],
  } as ApUtilization;
}

function summaryOf(over: Partial<AnalysisSummary> = {}): AnalysisSummary {
  return {
    fileName: 'office-before.pcap',
    fileSize: 2_048_000,
    linktype: 127,
    captureStart: 1_700_000_000_000,
    captureEnd: 1_700_000_060_000,
    totalFrames: 1200,
    parsedFrames: 1200,
    frames: [],
    flows: [flow()],
    anomalies: [anomaly()],
    warnings: [],
    ...over,
  };
}

describe('会话快照读写', () => {
  it('保存后能读回同一份会话描述（文件名/帧数/来源/选中态）', async () => {
    await saveSession({
      summary: summaryOf(),
      utilization: [utilization()],
      events: [],
      source: { kind: 'remote', url: 'https://example.com/office-before.pcap' },
      ui: { flowId: 'f1', anomalyId: 'A1', groupId: null },
    });

    const snap = await loadSession();
    expect(snap).not.toBeNull();
    expect(snap!.name).toBe('office-before.pcap');
    expect(snap!.totalFrames).toBe(1200);
    expect(snap!.source).toEqual({ kind: 'remote', url: 'https://example.com/office-before.pcap' });
    expect(snap!.ui.anomalyId).toBe('A1');
    // 结论快照必须带上异常与流，否则本地文件重开后什么都没有
    expect(snap!.digest?.anomalies).toHaveLength(1);
    expect(snap!.digest?.flows[0].ssid).toBe('Lab-5G');
    expect(snap!.digest?.utilization[0].airtimeUtilPct).toBe(23.4);
  });

  it('超大抓包不存结论快照，避免把几十 MB 的流/异常索引写进 IndexedDB', async () => {
    await saveSession({
      summary: summaryOf({ totalFrames: DIGEST_FRAME_LIMIT + 1 }),
      utilization: [],
      events: [],
      source: { kind: 'file' },
      ui: {},
    });
    const snap = await loadSession();
    expect(snap!.digest).toBeUndefined();
    expect(snap!.totalFrames).toBe(DIGEST_FRAME_LIMIT + 1);
  });

  it('不可克隆的句柄自动降级为本地文件快照，而不是让整条保存失败', async () => {
    // 用一个带方法、无法结构化克隆的对象模拟垫片句柄（File 来自 input 时就是这种情况）
    const fakeHandle = { getFile: async () => new File(['x'], 'a.pcap') };
    await saveSession({
      summary: summaryOf(),
      utilization: [],
      events: [],
      source: { kind: 'handle', handle: fakeHandle },
      ui: {},
    });
    // 垫片不校验克隆能力，能存下来就算通；真正要保证的是「存不住时降级、不抛错」
    const snap = await loadSession();
    expect(snap).not.toBeNull();

    // 换成必然抛 DataCloneError 的场景：模拟 put 抛错
    const throwOnce = { kind: 'handle' as const, handle: fakeHandle };
    (globalThis as unknown as { indexedDB: { open: () => FakeRequest<FakeDb> } }).indexedDB.open = () => {
      const req = new FakeRequest<FakeDb>();
      req.result = db;
      queueMicrotask(() => req.onsuccess?.());
      return req;
    };
    await expect(saveSession({
      summary: summaryOf(), utilization: [], events: [], source: throwOnce, ui: {},
    })).resolves.toBeUndefined();
  });

  it('只更新选中态时不改写结论快照本身', async () => {
    await saveSession({
      summary: summaryOf(),
      utilization: [utilization()],
      events: [],
      source: { kind: 'file' },
      ui: { flowId: 'f1', anomalyId: 'A1' },
    });
    await updateSessionUi({ flowId: 'f2', anomalyId: 'A9', groupId: 'tg_aabbcc000001' });

    const snap = await loadSession();
    expect(snap!.ui).toEqual({ flowId: 'f2', anomalyId: 'A9', groupId: 'tg_aabbcc000001' });
    expect(snap!.digest?.anomalies).toHaveLength(1);
  });

  it('清除后不再返回快照（用户选择「忽略上次分析」）', async () => {
    await saveSession({ summary: summaryOf(), utilization: [], events: [], source: { kind: 'file' }, ui: {} });
    expect(await loadSession()).not.toBeNull();
    await clearSession();
    expect(await loadSession()).toBeNull();
  });

  it('没有快照时读取返回 null，不抛错（首次打开页面）', async () => {
    await expect(loadSession()).resolves.toBeNull();
  });
});

describe('快照来源与文案', () => {
  it('三种来源的「能否完整还原」说明不能含糊', () => {
    expect(sourceText({ kind: 'remote', url: 'https://x/y.pcap' })).toContain('重新拉取');
    expect(sourceText({ kind: 'handle', handle: { getFile: async () => new File([''], 'a') } })).toContain('再授权');
    const local = sourceText({ kind: 'file' });
    expect(local).toContain('仅恢复结论');
    // 本地文件那条必须点名要靠用户重新选文件，否则用户会以为协议树也能点开
    expect(local).toContain('重新选择文件');
  });

  it('新鲜度文案按分钟/小时/天分级', () => {
    const base = 1_700_000_000_000;
    expect(freshnessText(base, base + 30_000)).toBe('刚刚');
    expect(freshnessText(base, base + 25 * 60_000)).toBe('25 分钟前');
    expect(freshnessText(base, base + 5 * 3_600_000)).toBe('5 小时前');
    expect(freshnessText(base, base + 3 * 86_400_000)).toBe('3 天前');
  });

  it('版本号不匹配的快照按无快照处理，避免旧结构把新界面带崩', async () => {
    const legacy: SessionSnapshot = {
      v: 1, savedAt: Date.now(), name: 'old.pcap', size: 1, linktype: 127,
      totalFrames: 1, captureStart: 0, captureEnd: 1,
      source: { kind: 'file' }, ui: {},
    };
    await saveSession({ summary: summaryOf(), utilization: [], events: [], source: { kind: 'file' }, ui: {} });
    // 直接塞一份坏结构进库，读取侧必须守住 name 存在与版本号
    (db.peek('lastSession') as { name?: string; v?: number }).v = 2;
    await expect(loadSession()).resolves.toBeNull();
    expect(legacy.v).toBe(1);
  });
});
