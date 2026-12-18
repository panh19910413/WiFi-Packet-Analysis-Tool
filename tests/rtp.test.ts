import { describe, it, expect } from 'vitest';
import { parseRtp, analyzeRtpStreams, rtpPayloadName, RTP_JITTER_WARN_MS } from '../src/lib/rtp';
import { annotateRtp } from '../src/lib/rtp-anomaly';
import { annotateAmpdu } from '../src/lib/diagnostics';
import type { PcapFrame } from '../src/types/pcap';

/** 构造一个 RTP 包载荷：version=2, PT, seq, ts, ssrc */
function rtpBytes(pt: number, seq: number, ts: number, ssrc: number, payloadLen = 160): Uint8Array {
  const b = new Uint8Array(12 + payloadLen);
  b[0] = 0x80; // version 2, no padding/extension, csrc 0
  b[1] = pt & 0x7f;
  b[2] = (seq >> 8) & 0xff; b[3] = seq & 0xff;
  b[4] = (ts >>> 24) & 0xff; b[5] = (ts >>> 16) & 0xff; b[6] = (ts >>> 8) & 0xff; b[7] = ts & 0xff;
  b[8] = (ssrc >>> 24) & 0xff; b[9] = (ssrc >>> 16) & 0xff; b[10] = (ssrc >>> 8) & 0xff; b[11] = ssrc & 0xff;
  return b;
}

function frame(o: Partial<PcapFrame> & { index: number; tsMs: number }): PcapFrame {
  return {
    offset: 0, capturedLen: 200, originalLen: 200, linktype: 127,
    fcType: 2, subtype: 8, dir: 'dl', status: [],
    staMac: 'AA:AA:AA:AA:AA:01', apMac: 'BB:BB:BB:BB:BB:01',
    srcIP: '10.0.0.5', dstIP: '192.168.1.50', srcPort: 5000, dstPort: 51234,
    ...o,
  } as PcapFrame;
}

describe('RTP 头解析', () => {
  it('识别标准 RTP 头字段', () => {
    const h = parseRtp(rtpBytes(96, 1000, 160000, 0xdeadbeef));
    expect(h).toBeTruthy();
    expect(h!.version).toBe(2);
    expect(h!.payloadType).toBe(96);
    expect(h!.seq).toBe(1000);
    expect(h!.timestamp).toBe(160000);
    expect(h!.ssrc).toBe(0xdeadbeef);
    expect(h!.headerLen).toBe(12);
  });

  it('拒绝非 RTP 数据（version≠2）', () => {
    const b = rtpBytes(96, 1, 1, 1);
    b[0] = 0x40; // version 1
    expect(parseRtp(b)).toBeUndefined();
  });

  it('拒绝过短载荷', () => {
    expect(parseRtp(new Uint8Array(8))).toBeUndefined();
  });

  it('CSRC 越界时拒绝', () => {
    const b = rtpBytes(96, 1, 1, 1, 0);
    b[0] = 0x8f; // csrcCount = 15 → 需要 12+60 字节
    expect(parseRtp(b)).toBeUndefined();
  });

  it('载荷类型名可读', () => {
    expect(rtpPayloadName(0)).toBe('PCMU');
    expect(rtpPayloadName(8)).toBe('PCMA');
    expect(rtpPayloadName(96)).toContain('动态');
  });
});

describe('RTP 流质量分析', () => {
  it('连续包无丢包、抖动接近 0', () => {
    const frames: PcapFrame[] = [];
    for (let i = 0; i < 20; i++) {
      frames.push(frame({
        index: i + 1, tsMs: 1000 + i * 20,
        rtpSsrc: 0x1111, rtpSeq: 100 + i, rtpTimestamp: 160000 + i * 160, rtpPayloadType: 96,
      }));
    }
    const s = analyzeRtpStreams(frames);
    expect(s).toHaveLength(1);
    expect(s[0].packets).toBe(20);
    expect(s[0].lost).toBe(0);
    expect(s[0].lossPct).toBe(0);
    expect(s[0].jitterMs).toBeLessThan(1);
    expect(s[0].clockRate).toBe(8000);
  });

  it('序列号跳号识别为丢包', () => {
    const frames: PcapFrame[] = [];
    // 100..109 后直接跳到 115，中间丢 5 个
    const seqs = [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 115, 116, 117, 118, 119];
    seqs.forEach((q, i) => {
      frames.push(frame({
        index: i + 1, tsMs: 1000 + i * 20,
        rtpSsrc: 0x2222, rtpSeq: q, rtpTimestamp: 160000 + i * 160, rtpPayloadType: 96,
      }));
    });
    const s = analyzeRtpStreams(frames);
    expect(s[0].lost).toBe(5);
    expect(s[0].expected).toBe(20);
    expect(s[0].lossPct).toBe(25);
  });

  it('序列号回退识别为乱序而非丢包', () => {
    const frames: PcapFrame[] = [];
    const seqs = [100, 101, 103, 102, 104, 105];
    seqs.forEach((q, i) => {
      frames.push(frame({
        index: i + 1, tsMs: 1000 + i * 20,
        rtpSsrc: 0x3333, rtpSeq: q, rtpTimestamp: 160000 + i * 160, rtpPayloadType: 96,
      }));
    });
    const s = analyzeRtpStreams(frames);
    expect(s[0].reordered).toBe(1);
    expect(s[0].lost).toBe(0);
  });

  it('到达间隔抖动超阈时给出分位与最大间隔', () => {
    const frames: PcapFrame[] = [];
    // 前 10 包 20ms 均匀，第 11 包延迟 120ms 到达
    for (let i = 0; i < 10; i++) {
      frames.push(frame({
        index: i + 1, tsMs: 1000 + i * 20,
        rtpSsrc: 0x4444, rtpSeq: 100 + i, rtpTimestamp: 160000 + i * 160, rtpPayloadType: 96,
      }));
    }
    frames.push(frame({
      index: 11, tsMs: 1000 + 9 * 20 + 120,
      rtpSsrc: 0x4444, rtpSeq: 110, rtpTimestamp: 160000 + 10 * 160, rtpPayloadType: 96,
    }));
    const s = analyzeRtpStreams(frames);
    expect(s[0].maxGapMs).toBe(120);
    // RFC 3550 抖动是 1/16 平滑值：单次 100ms 尖峰衰减后约 6.3ms，非瞬时值
    expect(s[0].jitterMs).toBeGreaterThan(5);
    expect(s[0].gapP50Ms).toBe(20);
    // 锚定帧应落在造成最大间隔的那一帧
    expect(s[0].anchorFrameIndex).toBe(11);
  });

  it('持续抖动累积后超过告警线', () => {
    const frames: PcapFrame[] = [];
    // 到达间隔在 20ms / 120ms 之间大幅交替，持续抖动会被 RFC 3550 平滑值累积出来
    for (let i = 0; i < 60; i++) {
      frames.push(frame({
        index: i + 1, tsMs: 1000 + i * 70 + (i % 2 === 0 ? 0 : 50),
        rtpSsrc: 0x6666, rtpSeq: 100 + i, rtpTimestamp: 160000 + i * 160, rtpPayloadType: 96,
      }));
    }
    const s = analyzeRtpStreams(frames);
    expect(s[0].jitterMs).toBeGreaterThan(RTP_JITTER_WARN_MS);
  });

  it('不同 SSRC 分成不同流', () => {
    const frames: PcapFrame[] = [
      frame({ index: 1, tsMs: 1000, rtpSsrc: 1, rtpSeq: 1, rtpTimestamp: 0, rtpPayloadType: 96 }),
      frame({ index: 2, tsMs: 1020, rtpSsrc: 1, rtpSeq: 2, rtpTimestamp: 160, rtpPayloadType: 96 }),
      frame({ index: 3, tsMs: 1000, rtpSsrc: 2, rtpSeq: 1, rtpTimestamp: 0, rtpPayloadType: 96 }),
      frame({ index: 4, tsMs: 1020, rtpSsrc: 2, rtpSeq: 2, rtpTimestamp: 160, rtpPayloadType: 96 }),
    ];
    expect(analyzeRtpStreams(frames)).toHaveLength(2);
  });
});

describe('RTP 异常标注', () => {
  it('丢包超阈时给锚定帧打 rtp-loss', () => {
    const frames: PcapFrame[] = [];
    const seqs = [100, 101, 102, 110, 111, 112, 113, 114, 115, 116];
    seqs.forEach((q, i) => {
      frames.push(frame({
        index: i + 1, tsMs: 1000 + i * 20,
        rtpSsrc: 0x5555, rtpSeq: q, rtpTimestamp: 160000 + i * 160, rtpPayloadType: 96,
      }));
    });
    const hits = annotateRtp(frames);
    const all = frames.flatMap((f) => f.status);
    expect(all).toContain('rtp-loss');
    const hit = [...hits.values()][0];
    expect(hit.loss).toContain('丢包');
    expect(hit.loss).toContain('SSRC');
  });

  it('无 RTP 帧时不产生任何标注', () => {
    const frames = [frame({ index: 1, tsMs: 1000 }), frame({ index: 2, tsMs: 1020 })];
    expect(annotateRtp(frames).size).toBe(0);
  });
});

describe('A-MPDU 聚合关闭检测', () => {
  it('小包密集且无聚合时打 ampdu-disabled', () => {
    const frames: PcapFrame[] = [];
    for (let i = 0; i < 40; i++) {
      frames.push(frame({ index: i + 1, tsMs: 1000 + i * 5, originalLen: 120, capturedLen: 120 }));
    }
    annotateAmpdu(frames);
    const tagged = frames.filter((f) => f.status.includes('ampdu-disabled'));
    expect(tagged).toHaveLength(1);
    // 锚定帧应是最短的那一帧
    expect(tagged[0].originalLen).toBe(120);
  });

  it('聚合率达标时不误报', () => {
    const frames: PcapFrame[] = [];
    for (let i = 0; i < 40; i++) {
      frames.push(frame({ index: i + 1, tsMs: 1000 + i * 5, ampdu: i % 2 === 0 }));
    }
    annotateAmpdu(frames);
    expect(frames.some((f) => f.status.includes('ampdu-disabled'))).toBe(false);
  });

  it('帧数不足 30 时不判定', () => {
    const frames: PcapFrame[] = [];
    for (let i = 0; i < 10; i++) frames.push(frame({ index: i + 1, tsMs: 1000 + i * 5 }));
    annotateAmpdu(frames);
    expect(frames.some((f) => f.status.includes('ampdu-disabled'))).toBe(false);
  });
});
