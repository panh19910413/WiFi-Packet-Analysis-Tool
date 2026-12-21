// ============ 邻区抢占 / 介质饱和：AP 级结论必须成为帧级异常点 ============
// 这两类问题没有单帧能独立证明，判定在 AP 聚合层完成后再挂到代表帧上。
// 这里验证三件事：触发条件、证据带量化数字、异常点归属到该 AP 的流（否则 AP/流筛选会把它过滤掉）。
import { describe, it, expect } from 'vitest';
import { detectAnomalies } from '../src/lib/diagnostics';
import type { PcapFrame, StaApFlow } from '../src/types/pcap';

const AP_A = 'aa:bb:cc:00:00:0a';
const AP_B = 'aa:bb:cc:00:00:0b';
const STA_A = '11:22:33:00:00:01';
const STA_B = '11:22:33:00:00:02';

function frame(o: Partial<PcapFrame> & { index: number; tsMs: number }): PcapFrame {
  return { offset: 0, capturedLen: 400, originalLen: 400, linktype: 127, status: [], ...o } as PcapFrame;
}

/**
 * 造一个 BSS 的下行数据帧序列：stepMs 越小越挤占介质。
 * 注意统计窗口有 1s 下限（不足 1s 的片段按 1s 预算折算，避免单帧把利用率顶到 100%），
 * 因此夹具必须让「帧间隔 × 帧数」真实跨过 1s，占用率才是可解释的时间预算而不是采样假象。
 */
function bss(ap: string, sta: string, n: number, stepMs: number, rateKbps: number): PcapFrame[] {
  return Array.from({ length: n }, (_, i) =>
    frame({
      index: 0, tsMs: i * stepMs, fcType: 2, dir: 'dl',
      apMac: ap, staMac: sta, addr1: sta, addr2: ap, addr3: ap,
      channelFreqMHz: 5180, channel: 36, chanWidthMHz: 20,
      originalLen: 1400, capturedLen: 1400, rateKbps, signalDbmHint: -50, band: '5G',
    }),
  );
}

function run(frames: PcapFrame[]) {
  frames.sort((a, b) => a.tsMs - b.tsMs);
  frames.forEach((f, i) => (f.index = i + 1));
  const byIdx = new Map(frames.map((f) => [f.index, f]));
  const flows: StaApFlow[] = [...new Set(frames.map((f) => f.apMac))].map((ap, k) => {
    const own = frames.filter((f) => f.apMac === ap);
    return {
      id: `f${k + 1}`, staMac: own[0].staMac!, apMac: ap!,
      frames: own.map((f) => f.index),
      upFrames: 0, downFrames: own.length, bytesUp: 0, bytesDown: 0,
      firstTs: own[0].tsMs, lastTs: own[own.length - 1].tsMs, durationMs: 0,
      retransmits: 0, anomalyCount: 0, healthScore: 100,
    } as StaApFlow;
  });
  const anomalies = detectAnomalies(frames as never, flows, byIdx as never, null).points;
  const flowOf = (ap: string) => flows.find((f) => f.apMac === ap)!.id;
  return { anomalies, flowOf };
}

describe('邻区抢占 / 介质饱和 进入异常事件表', () => {
  it('同信道邻区抢走可观空口 → 邻区抢占（警告），证据点名邻区与介质份额', () => {
    // 600 帧 × 2ms ≈ 1.2s 窗口：各自占约 13%，邻区可见份额越线但合计远未打满
    const { anomalies, flowOf } = run([...bss(AP_A, STA_A, 600, 2, 60000), ...bss(AP_B, STA_B, 600, 2, 60000)]);
    const hit = anomalies.filter((a) => a.type === 'co-channel-contention');
    expect(hit.length).toBeGreaterThan(0);
    expect(hit[0].severity).toBe('warning');
    // 归属必须是该 AP 自己的流：异常表按 activeGroupId/selectedFlowId 收敛，挂错流会被筛掉
    expect(hit[0].flowId).toBe(flowOf(AP_A));
    expect(hit[0].evidence).toContain('邻区');
    expect(hit[0].evidence).toContain('份额');
    // 总占用还没打满，不应误报介质饱和
    expect(anomalies.some((a) => a.type === 'medium-saturated')).toBe(false);
  });

  it('自身低速大包把介质吃满且无邻区 → 介质饱和（严重），不误报邻区抢占', () => {
    // 6Mbps 大包单帧约占 1.93ms 空口，2ms 间隔 → 实际占用约 96%，是真实的介质打满
    const { anomalies } = run(bss(AP_A, STA_A, 600, 2, 6000));
    const hit = anomalies.filter((a) => a.type === 'medium-saturated');
    expect(hit.length).toBe(1);
    expect(hit[0].severity).toBe('critical');
    expect(hit[0].evidence).toContain('合计占用');
    expect(hit[0].evidence).toContain('重传');
    expect(anomalies.some((a) => a.type === 'co-channel-contention')).toBe(false);
  });

  it('邻区竞争 + 介质打满同时成立时两条规则都产出，且各挂在自己的 AP 上', () => {
    const { anomalies, flowOf } = run([...bss(AP_A, STA_A, 600, 2, 6000), ...bss(AP_B, STA_B, 600, 2, 6000)]);
    const pre = anomalies.filter((a) => a.type === 'co-channel-contention');
    const sat = anomalies.filter((a) => a.type === 'medium-saturated');
    expect(pre.length).toBe(2);
    expect(sat.length).toBe(2);
    expect(pre.map((a) => a.flowId).sort()).toEqual([flowOf(AP_A), flowOf(AP_B)].sort());
    // 锚点必须落在该 AP 最费空口的那一帧上，上下文窗口才有意义
    for (const a of sat) expect(a.frameIndex).toBeGreaterThan(0);
  });
});

describe('演示场景：同信道邻区竞争', () => {
  it('co-channel-interference 走真实解析链路后必须产出邻区抢占异常点', async () => {
    const { buildDemoPcap } = await import('../src/lib/demo-library');
    const { analyzePcap } = await import('../src/lib/pcap-parser');
    const buf = await buildDemoPcap('co-channel-interference');
    expect(buf).toBeTruthy();
    const sum = analyzePcap(buf!, 'demo_cochannel_interference.pcap', buf!.byteLength);
    const types = sum.anomalies.map((a) => a.type);
    expect(types).toContain('co-channel-contention');
    // 邻区异常必须归属到有数据流的 AP，否则异常表按流/AP 收敛时会被筛掉
    const flowIds = new Set(sum.flows.map((f) => f.id));
    for (const a of sum.anomalies.filter((x) => x.type === 'co-channel-contention')) {
      expect(flowIds.has(a.flowId)).toBe(true);
    }
  });
});
