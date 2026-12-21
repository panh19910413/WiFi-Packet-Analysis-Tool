// ============ 事件级抢占叙事：切段 / 释放 / 接力 / 跨信道排除 / 未发现 ============
// 验收口径：所有结论都必须能落到具体帧号；取不到数据时留空并由 gaps 说明原因，
// 不允许用 AP 邻区统计或 TCP 端点信息填空。
import { describe, expect, it } from 'vitest';
import type { PcapFrame, StaApFlow } from '../src/types/pcap';
import { computeContentionNarrative, SEGMENT_GAP_MS, PREEMPT_LOOKBACK_MS } from '../src/lib/contention-narrative';

// 注意：真实 BSSID 必为单播（首字节 LSB=0）。0xBB/0xDD/0xFF 这类奇数值会被当作组播地址正确排除，
// 测试桩必须用单播地址，否则整帧被跳过、断言会「看起来像功能坏了」。
const STA = 'AC:AC:AC:AC:AC:01';
const AP = 'B4:B4:B4:B4:B4:01';
const PEER_A = 'CC:CC:CC:CC:CC:01';
// 0xDD/0xFF 首字节 LSB=1 属组播段，会被正确排除；这里必须用单播地址作抢占方
const PEER_B = 'D4:D4:D4:D4:D4:01';
const PEER_C = 'EE:EE:EE:EE:EE:01';
const FLOW = `${STA}>${AP}`;

const flow: StaApFlow = {
  id: FLOW, staMac: STA, apMac: AP, ssid: 'Lab-5G', frames: [],
  upFrames: 1, downFrames: 1, bytesUp: 200, bytesDown: 200, firstTs: 1000, lastTs: 1040,
  durationMs: 40, retransmits: 0, anomalyCount: 1, healthScore: 60,
};

/** 默认给 5G ch36：抢占用例里要显式覆盖 peer 的信道才能验证「跨信道排除」 */
function frame(index: number, tsMs: number, extra: Partial<PcapFrame> = {}): PcapFrame {
  return {
    index, offset: 0, capturedLen: 200, originalLen: 200, tsMs, linktype: 127,
    fcType: 2, dir: 'dl', status: [], channel: 36, band: '5G',
    ...extra,
  };
}

/** 目标流帧：AP→STA 下行 */
const own = (index: number, tsMs: number, extra: Partial<PcapFrame> = {}) =>
  frame(index, tsMs, { apMac: AP, staMac: STA, dir: 'dl', ...extra });
/** 他方 BSS 帧 */
// 注意 staMac 首字节必须是单播（LSB=0）：0xFF 开头会被 isGroupAddr 判成组播地址而整帧排除
const peer = (index: number, tsMs: number, bssid: string, extra: Partial<PcapFrame> = {}) =>
  frame(index, tsMs, { apMac: bssid, staMac: 'F0:F0:F0:00:00:10', dir: 'dl', ...extra });

function narrate(frames: PcapFrame[], startMs: number, endMs: number, flows: StaApFlow[] = [flow]) {
  return computeContentionNarrative({
    event: { startMs, endMs, frameStart: 1, frameEnd: frames.length, flowId: FLOW },
    flows,
    frames,
    byIdx: new Map(frames.map((f) => [f.index, f])),
  });
}

describe('抢占段切分与起止帧', () => {
  it('同方帧间隔小于合并窗口时并成一段，给出起止帧号与累计空口', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1008 + SEGMENT_GAP_MS + 1, PEER_A), // 间隔越过合并窗口 → 另起一段（单帧、0ms，未达门槛被丢弃）
    ];
    const n = narrate(frames, 1000, 1050);
    // 第一段 3 帧；第二段只有 1 帧且时长为 0，未达门槛被过滤
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].firstFrame).toBe(2);
    expect(n.segments[0].lastFrame).toBe(3);
    expect(n.segments[0].startMs).toBe(1005);
    expect(n.segments[0].endMs).toBe(1008);
    expect(n.segments[0].frames).toBe(3 - 1);
    expect(n.segments[0].airtimeUs).toBeGreaterThan(0);
    expect(n.segments[0].party.mac).toBe(PEER_A);
    expect(n.segments[0].party.kind).toBe('peer-bss');
  });

  it('单帧噪声不成段：帧数与持续时长都没到门槛时整段丢弃', () => {
    const frames = [own(1, 1000), peer(2, 1005, PEER_A)];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(0);
    // 采到了他方帧但没成段 vs 压根没采到，是两种不同的缺口，都必须写出来
    expect(n.gaps.join(' ')).toMatch(/未采到他方|不足以判定/);
  });

  it('同 AP 下其他 STA 抢占标记为内部竞争，不混成他方 BSS', () => {
    const OTHER = 'F0:F0:F0:00:00:99';
    const frames = [
      own(1, 1000),
      frame(2, 1005, { apMac: AP, staMac: OTHER, dir: 'ul' }),
      frame(3, 1008, { apMac: AP, staMac: OTHER, dir: 'ul' }),
      frame(4, 1011, { apMac: AP, staMac: OTHER, dir: 'ul' }),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].party.kind).toBe('same-bss-other-sta');
    expect(n.segments[0].party.mac).toBe(OTHER);
  });

  it('组播/广播地址不会被当成抢占方', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, 'FF:FF:FF:FF:FF:FF'),
      peer(3, 1008, 'FF:FF:FF:FF:FF:FF'),
      peer(4, 1011, 'FF:FF:FF:FF:FF:FF'),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(0);
  });
});

describe('释放时刻与判定依据', () => {
  it('段后静默期内目标流成功首传 → 释放依据为 target-resumed，并锚定该帧', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1014), // 段结束后 3ms 的成功帧
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].release.evidence).toBe('target-resumed');
    expect(n.segments[0].release.atMs).toBe(1014);
    expect(n.segments[0].release.frameIndex).toBe(5);
  });

  it('段结束后目标流没有成功帧 → 依据降级为 busy-ended，不谎称已释放', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1040, { retry: true }), // 重传帧不算「恢复成功」
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments[0].release.evidence).toBe('busy-ended');
    expect(n.segments[0].release.atMs).toBe(1011);
  });

  it('抢占方一直发到窗口末端 → not-released', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1030, PEER_A),
      peer(3, 1033, PEER_A),
      peer(4, 1036, PEER_A),
    ];
    const n = narrate(frames, 1000, 1037);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].release.evidence).toBe('not-released');
    expect(n.segments[0].release.frameIndex).toBe(4);
  });
});

describe('接力交接', () => {
  it('三段不同来源依次抢占时给出两条 handoff，并记录间隔', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1014),
      peer(6, 1016, PEER_B),
      peer(7, 1019, PEER_B),
      peer(8, 1022, PEER_B),
      own(9, 1025),
      peer(10, 1028, PEER_C),
      peer(11, 1031, PEER_C),
      peer(12, 1034, PEER_C),
      own(13, 1038),
    ];
    const n = narrate(frames, 1000, 1040);
    expect(n.segments.map((s) => s.party.mac)).toEqual([PEER_A, PEER_B, PEER_C]);
    expect(n.handoffs).toHaveLength(2);
    expect(n.handoffs[0].fromMac).toBe(PEER_A);
    expect(n.handoffs[0].toMac).toBe(PEER_B);
    expect(n.handoffs[0].gapMs).toBe(5);
    expect(n.handoffs[1].fromMac).toBe(PEER_B);
    expect(n.handoffs[1].toMac).toBe(PEER_C);
    expect(n.handoff?.toMac).toBe(PEER_B);
    // 四问答：抢占方取空口最长的一段（三段等长时取最先出现的那段）
    expect(n.preemptor?.party.mac).toBe(PEER_A);
    expect(n.preemptor?.sharePct).toBeGreaterThan(0);
    expect(n.release?.evidence).toBe('target-resumed');
  });

  it('两段间隔超出接力窗口时不算交接', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1200),
      peer(6, 1300, PEER_B),
      peer(7, 1303, PEER_B),
      peer(8, 1306, PEER_B),
    ];
    const n = narrate(frames, 1000, 1310);
    expect(n.segments).toHaveLength(2);
    expect(n.handoffs).toHaveLength(0);
    expect(n.handoff).toBeUndefined();
  });
});

describe('重传起点与首传回溯', () => {
  it('按 seq 在同流内找到首传帧，给出等待时长', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      own(2, 1030, { seq: 7, retry: true }),
      peer(3, 1031, PEER_A),
      peer(4, 1034, PEER_A),
      peer(5, 1037, PEER_A),
    ];
    const n = narrate(frames, 1020, 1040);
    expect(n.retransmit?.frameIndex).toBe(2);
    expect(n.retransmit?.firstAttemptFrame).toBe(1);
    expect(n.retransmit?.waitedMs).toBe(30);
    expect(n.retransmit?.note).toBeUndefined();
  });

  it('抓包没有序列号时只给重传帧号，并注明无法回溯首传', () => {
    const frames = [
      own(1, 1000),
      own(2, 1005, { retry: true }),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      peer(5, 1014, PEER_A),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.retransmit?.frameIndex).toBe(2);
    expect(n.retransmit?.firstAttemptFrame).toBeUndefined();
    expect(n.retransmit?.waitedMs).toBeUndefined();
    expect(n.retransmit?.note).toContain('序列号');
  });

  it('首传帧落在抓包起点之前时明确写未找到，不拿别的帧顶替', () => {
    const frames = [
      own(1, 1000, { seq: 9, retry: true }),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.retransmit?.firstAttemptFrame).toBeUndefined();
    expect(n.retransmit?.note).toContain('未找到');
  });
});

describe('跨信道排除与数据缺口', () => {
  it('2.4G 的邻区帧与 5G 目标流不重叠，直接排除并写进 gaps', () => {
    const frames = [
      own(1, 1000), // ch36 / 5G
      peer(2, 1005, PEER_A, { channel: 1, band: '2.4G' }),
      peer(3, 1008, PEER_A, { channel: 1, band: '2.4G' }),
      peer(4, 1011, PEER_A, { channel: 1, band: '2.4G' }),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.targetChannel).toBe(36);
    expect(n.segments).toHaveLength(0);
    const text = n.gaps.join(' ');
    expect(text).toContain('不重叠');
    expect(text).toContain('3');
  });

  it('同信道邻区不被排除', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.gaps.join(' ')).not.toContain('不重叠');
  });
});

describe('取不到数据时如实写未发现', () => {
  it('窗口内没有他方帧：四问答全部为空，并说明原因', () => {
    const frames = [own(1, 1000), own(2, 1010), own(3, 1020)];
    const n = narrate(frames, 1000, 1040);
    expect(n.segments).toHaveLength(0);
    expect(n.preemptor).toBeUndefined();
    expect(n.retransmit).toBeUndefined();
    expect(n.release).toBeUndefined();
    expect(n.handoff).toBeUndefined();
    expect(n.gaps.join(' ')).toContain('未采到他方');
  });

  it('事件里没有重传帧时不产出重传结论（不去别处找）', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1014),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.retransmit).toBeUndefined();
    expect(n.preemptor).toBeDefined();
  });

  it('窗口回看量已经包含在结论里：首传帧早于事件起点也能算进窗口', () => {
    const frames = [
      own(1, 900, { seq: 3 }),
      own(2, 1000, { seq: 3, retry: true }),
      peer(3, 1002, PEER_A),
      peer(4, 1005, PEER_A),
      peer(5, 1008, PEER_A),
    ];
    const n = narrate(frames, 1000, 1012);
    // 首传帧在事件起点之前，窗口需向前扩到它
    expect(n.window.startMs).toBe(900);
    expect(n.window.startMs).toBeLessThan(1000 - PREEMPT_LOOKBACK_MS + 1);
    expect(n.retransmit?.firstAttemptFrame).toBe(1);
  });
});
