// ============ 事件级抢占叙事：自适应切段 / 因果链窗口 / 释放四值 / 重传成功证据 ============
// 验收口径：
//   · 切段阈值按「抢占方自身帧间隔中位数 × 4」自适应（夹在 [10,120]ms），不再用固定 60/10ms；
//   · 因果链（首传 → 末次重传）范围内的同源帧强制并为同一次抢占，链外照常断开；
//   · 释放判定四值 target-resumed / busy-ended / still-active / unverified，只有前两值 confirmsRelease=true；
//   · 重传成功必须能点名 ACK / BlockAck / 同流 seq+1 三种证据之一，取不到就写明原因；
//   · 所有结论都必须落到具体帧号；缺数据时留空并写 gaps，不允许用 AP 邻区统计或 TCP 端点填空。
import { describe, expect, it } from 'vitest';
import type { PcapFrame, StaApFlow } from '../src/types/pcap';
import { computeContentionNarrative, PREEMPT_LOOKBACK_MS, SEGMENT_GAP_MS } from '../src/lib/contention-narrative';

// 真实 BSSID 必为单播（首字节 LSB=0）。0xBB/0xDD/0xFF 这类奇数值会被当作组播地址正确排除，
// 测试桩必须用单播地址，否则整帧被跳过、断言会「看起来像功能坏了」。
const STA = 'AC:AC:AC:AC:AC:01';
const AP = 'B4:B4:B4:B4:B4:01';
const PEER_A = 'CC:CC:CC:CC:CC:01';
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
const peer = (index: number, tsMs: number, bssid: string, extra: Partial<PcapFrame> = {}) =>
  frame(index, tsMs, { apMac: bssid, staMac: 'F0:F0:F0:00:00:10', dir: 'dl', ...extra });

/**
 * 802.11 ACK 控制帧（fcType=1 / subtype=13）：10 字节短帧，addr1 是被确认帧的发送方。
 * 它没有 apMac/staMac，因此不会被他方帧分类逻辑误当成抢占来源。
 */
const ack = (index: number, tsMs: number, to: string) =>
  frame(index, tsMs, { fcType: 1, subtype: 13, dir: 'dl', addr1: to, apMac: undefined, staMac: undefined, capturedLen: 10, originalLen: 10 });
/** 802.11 BlockAck（fcType=1 / subtype=9） */
const blockAck = (index: number, tsMs: number, to: string) =>
  frame(index, tsMs, { fcType: 1, subtype: 9, dir: 'dl', addr1: to, apMac: undefined, staMac: undefined, capturedLen: 32, originalLen: 32 });

function narrate(frames: PcapFrame[], startMs: number, endMs: number, flows: StaApFlow[] = [flow]) {
  return computeContentionNarrative({
    event: { startMs, endMs, frameStart: 1, frameEnd: frames.length, flowId: FLOW },
    flows,
    frames,
    byIdx: new Map(frames.map((f) => [f.index, f])),
  });
}

describe('自适应切段：按抢占方自身发包节奏决定合并窗口', () => {
  it('同源间隔中位数 3ms → 阈值 12ms，12ms 空档仍并成一段（固定 10ms 会误切）', () => {
    // 间隔 3 / 3 / 12，中位数 3 → 阈值 3×4=12，最后一帧仍落在同一段
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      peer(5, 1023, PEER_A),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].firstFrame).toBe(2);
    expect(n.segments[0].lastFrame).toBe(5);
    expect(n.segments[0].frames).toBe(4);
    expect(n.segments[0].startMs).toBe(1005);
    expect(n.segments[0].endMs).toBe(1023);
    expect(n.segments[0].party.mac).toBe(PEER_A);
    expect(n.segments[0].party.kind).toBe('peer-bss');
  });

  it('链外同源 30ms 空档超过自适应阈值 → 切开，单帧碎段被门槛丢弃', () => {
    // 间隔 3 / 3 / 30，中位数 3 → 阈值 12；没有重传链，30ms 必须断开
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      peer(5, 1041, PEER_A),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].frames).toBe(3);
    expect(n.segments[0].lastFrame).toBe(4);
  });

  it('因果链内的大空档强制同段：干扰方退避几十毫秒不算「换了一次抢占」', () => {
    // 首传 1000 → 末次重传 1100 构成因果链；peer 1002/1005/1008/1068 全在链内。
    // 中位数 3 → 阈值 12，60ms 空档本来会被切开，链内规则必须把它并回去。
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1002, PEER_A),
      peer(3, 1005, PEER_A),
      peer(4, 1008, PEER_A),
      peer(5, 1068, PEER_A),
      own(6, 1100, { seq: 7, retry: true }),
    ];
    const n = narrate(frames, 1000, 1100);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].frames).toBe(4);
    expect(n.segments[0].endMs).toBe(1068);
  });

  it('单帧噪声不成段：帧数与持续时长都没到门槛时整段丢弃', () => {
    const frames = [own(1, 1000), peer(2, 1005, PEER_A)];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(0);
    expect(n.gaps.join(' ')).toMatch(/未采到他方|不足以判定/);
  });

  it('同一帧间隔恰好等于下限阈值时仍合并（阈值是闭区间）', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1005 + SEGMENT_GAP_MS, PEER_A),
      peer(4, 1005 + SEGMENT_GAP_MS * 2, PEER_A),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.segments[0].frames).toBe(3);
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

describe('释放判定四值与 confirmsRelease', () => {
  it('段后静默期内目标流成功首传 → target-resumed，confirmsRelease=true', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1014),
    ];
    const n = narrate(frames, 1000, 1050);
    const rel = n.segments[0].release;
    expect(rel.evidence).toBe('target-resumed');
    expect(rel.confirmsRelease).toBe(true);
    expect(rel.atMs).toBe(1014);
    expect(rel.frameIndex).toBe(5);
  });

  it('段后目标流只有重传帧、且已停发超过自身节奏 → busy-ended，但不谎称链路恢复', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1040, { retry: true }),
    ];
    const n = narrate(frames, 1000, 1050);
    const rel = n.segments[0].release;
    expect(rel.evidence).toBe('busy-ended');
    expect(rel.confirmsRelease).toBe(true);
    expect(rel.frameIndex).toBe(4);
  });

  it('抢占方一路发到观测窗口末端 → still-active，confirmsRelease=false，只给最后观测帧', () => {
    // 间隔 30ms（中位数 30）→ 释放静默阈值取上限 20ms；段尾距窗口末端正好 20ms，
    // 窗口内没有更晚的该方帧，说明「到窗口结束都没看到它松手」。
    const frames = [
      own(1, 1000),
      own(2, 1010),
      own(3, 1020),
      peer(4, 1030, PEER_A),
      peer(5, 1060, PEER_A),
      peer(6, 1090, PEER_A),
    ];
    const n = narrate(frames, 1000, 1090);
    const rel = n.segments[0].release;
    expect(rel.evidence).toBe('still-active');
    expect(rel.confirmsRelease).toBe(false);
    expect(rel.frameIndex).toBe(6);
  });

  it('目标流样本不足（<3 帧）时不猜释放 → unverified，confirmsRelease=false', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
    ];
    const n = narrate(frames, 1000, 1020);
    const rel = n.segments[0].release;
    expect(rel.evidence).toBe('unverified');
    expect(rel.confirmsRelease).toBe(false);
    expect(rel.frameIndex).toBe(4);
  });

  it('目标流帧恢复但不是释放（间隔过短）→ 不算 target-resumed', () => {
    const frames = [
      own(1, 1000),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      // 段尾后 1ms 就发，达不到静默期要求：这是在竞争里抢到的发送，不是对方松手
      own(5, 1012),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments[0].release.evidence).not.toBe('target-resumed');
  });
});

describe('重传成功证据：ACK / BlockAck / 同流 seq+1', () => {
  it('重传后 1ms 出现 ACK 控制帧 → successKind=ack，点名确认帧', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1030, { seq: 7, retry: true }),
      ack(6, 1031, AP),
    ];
    const n = narrate(frames, 1000, 1040);
    expect(n.retransmit?.frameIndex).toBe(5);
    expect(n.retransmit?.firstAttemptFrame).toBe(1);
    expect(n.retransmit?.successKind).toBe('ack');
    expect(n.retransmit?.successFrame).toBe(6);
    expect(n.retransmit?.successMs).toBe(1031);
    expect(n.retransmit?.successNote).toBeUndefined();
  });

  it('重传后收到 BlockAck → successKind=blockack', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1030, { seq: 7, retry: true }),
      blockAck(6, 1031, AP),
    ];
    const n = narrate(frames, 1000, 1040);
    expect(n.retransmit?.successKind).toBe('blockack');
    expect(n.retransmit?.successFrame).toBe(6);
  });

  it('没有控制帧时用同流下一序列号作证据 → successKind=next-seq', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1030, { seq: 7, retry: true }),
      own(6, 1035, { seq: 8 }),
    ];
    const n = narrate(frames, 1000, 1040);
    expect(n.retransmit?.successKind).toBe('next-seq');
    expect(n.retransmit?.successFrame).toBe(6);
  });

  it('三种证据都取不到时写明原因，不编造确认帧', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1005, PEER_A),
      peer(3, 1008, PEER_A),
      peer(4, 1011, PEER_A),
      own(5, 1030, { seq: 7, retry: true }),
    ];
    const n = narrate(frames, 1000, 1040);
    expect(n.retransmit?.successFrame).toBeUndefined();
    expect(n.retransmit?.successKind).toBeUndefined();
    expect(n.retransmit?.successNote).toBeTruthy();
  });

  it('同 seq 连续重发多次时给出重发次数与链尾帧号', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      own(2, 1010, { seq: 7, retry: true }),
      own(3, 1020, { seq: 7, retry: true }),
      own(4, 1030, { seq: 7, retry: true }),
      peer(5, 1032, PEER_A),
      peer(6, 1035, PEER_A),
      peer(7, 1038, PEER_A),
      ack(8, 1041, AP),
    ];
    const n = narrate(frames, 1000, 1045);
    expect(n.retransmit?.frameIndex).toBe(2);
    expect(n.retransmit?.retryCount).toBe(3);
    expect(n.retransmit?.lastRetryFrame).toBe(4);
    expect(n.retransmit?.successKind).toBe('ack');
    expect(n.retransmit?.successFrame).toBe(8);
  });
});

describe('窗口跟随因果链', () => {
  it('首传早于事件起点时窗口向前扩到首传前一个回看量', () => {
    const frames = [
      own(1, 900, { seq: 3 }),
      own(2, 1000, { seq: 3, retry: true }),
      peer(3, 1002, PEER_A),
      peer(4, 1005, PEER_A),
      peer(5, 1008, PEER_A),
    ];
    const n = narrate(frames, 1000, 1012);
    expect(n.window.startMs).toBe(900 - PREEMPT_LOOKBACK_MS);
    expect(n.retransmit?.firstAttemptFrame).toBe(1);
  });

  it('窗口末端跟链尾而非事件终点：链外的后续突发不会被吸进来', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1002, PEER_A),
      peer(3, 1005, PEER_A),
      peer(4, 1008, PEER_A),
      own(5, 1030, { seq: 7, retry: true }),
      ack(6, 1031, AP),
      // 链尾之后很远的另一波突发：不在因果链上，不能算进这次抢占
      peer(7, 1100, PEER_B),
      peer(8, 1103, PEER_B),
      peer(9, 1106, PEER_B),
    ];
    const n = narrate(frames, 1000, 1200);
    expect(n.window.endMs).toBe(1030 + 20);
    expect(n.segments.every((s) => s.party.mac !== PEER_B)).toBe(true);
  });

  it('远处才出现的确认不拉长窗口，但成功证据照常保留', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      peer(2, 1002, PEER_A),
      peer(3, 1005, PEER_A),
      peer(4, 1008, PEER_A),
      own(5, 1030, { seq: 7, retry: true }),
      own(6, 1200, { seq: 8 }),
    ];
    const n = narrate(frames, 1000, 1200);
    expect(n.window.endMs).toBe(1050);
    expect(n.retransmit?.successKind).toBe('next-seq');
    expect(n.retransmit?.successFrame).toBe(6);
  });
});

describe('抢占方与接力', () => {
  it('三段不同来源依次抢占时给出两条 handoff，并按空口占用选抢占方', () => {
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
    expect(n.preemptor?.party.mac).toBe(PEER_A);
    expect(n.preemptor?.sharePct).toBeGreaterThan(0);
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

  it('抢占方只从本次重传之前开始的段里选，重传之后才出现的段不背这次锅', () => {
    const frames = [
      own(1, 1000, { seq: 7 }),
      own(2, 1030, { seq: 7, retry: true }),
      ack(3, 1031, AP),
      // 重传之后才开始的另一段（时间晚于锚点），不能成为这次重传的原因
      peer(4, 1040, PEER_B),
      peer(5, 1043, PEER_B),
      peer(6, 1046, PEER_B),
    ];
    const n = narrate(frames, 1000, 1050);
    expect(n.segments).toHaveLength(1);
    expect(n.preemptor).toBeUndefined();
    expect(n.gaps.join(' ')).toContain('重传');
  });
});

describe('跨信道排除与数据缺口', () => {
  it('2.4G 的邻区帧与 5G 目标流不重叠，直接排除并写进 gaps', () => {
    const frames = [
      own(1, 1000),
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
