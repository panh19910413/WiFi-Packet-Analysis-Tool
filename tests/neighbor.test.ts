import { describe, it, expect } from 'vitest';
import { analyzeApUtilization } from '../src/lib/ap-utilization';
import { overlapRatio } from '../src/lib/channel-overlap';
import type { PcapFrame } from '../src/types/pcap';

function frame(o: Partial<PcapFrame> & { index: number; tsMs: number }): PcapFrame {
  return { offset: 0, capturedLen: 400, originalLen: 400, linktype: 127, status: [], ...o } as PcapFrame;
}

const AP_A = 'aa:bb:cc:00:00:0a';
const AP_B = 'aa:bb:cc:00:00:0b';
const AP_C = 'aa:bb:cc:00:00:0c';

/** 造一个 BSS 的下行数据帧序列（带频点/带宽，邻区判定依赖这两个字段） */
function bss(ap: string, sta: string, freq: number, ch: number, n: number, from: number, width = 20, len = 400): PcapFrame[] {
  const out: PcapFrame[] = [];
  for (let i = 0; i < n; i++) {
    out.push(frame({
      index: from + i, tsMs: i * 2, fcType: 2, dir: 'dl',
      apMac: ap, staMac: sta, addr1: sta, addr2: ap, addr3: ap,
      channelFreqMHz: freq, channel: ch, chanWidthMHz: width,
      originalLen: len, capturedLen: len, rateKbps: 60000, signalDbmHint: -50, band: freq >= 5950 ? '6G' : '5G',
    }));
  }
  return out;
}

describe('占频区间重叠计算', () => {
  it('同频 20MHz 完全重叠，相邻 20MHz 不重叠', () => {
    expect(overlapRatio(5180, 20, 5180, 20)).toBe(1);
    expect(overlapRatio(5180, 20, 5200, 20)).toBe(0);
  });

  it('2.4G 相邻信道按频谱实际重叠计入（ch1 vs ch2 = 75%）', () => {
    expect(overlapRatio(2412, 20, 2417, 20)).toBeCloseTo(0.75, 5); // ch1 vs ch2（间隔 5MHz）
    expect(overlapRatio(2412, 20, 2422, 20)).toBeCloseTo(0.5, 5);  // ch1 vs ch3（间隔 10MHz）
    expect(overlapRatio(2412, 20, 2427, 20)).toBeCloseTo(0.25, 5); // ch1 vs ch4（间隔 15MHz）
  });

  it('40MHz 宽信道覆盖 20MHz 时记为完全重叠（分母取较窄一方）', () => {
    expect(overlapRatio(5180, 20, 5190, 40)).toBe(1);
    // 部分咬合：20MHz@5180 与 40MHz@5200 共享 10MHz 频段
    expect(overlapRatio(5180, 20, 5200, 40)).toBeCloseTo(0.5, 5);
  });
});

describe('邻区竞争：其他 AP 同时占用介质', () => {
  it('同信道邻区进入明细，并给出干扰占比与介质竞争份额', () => {
    const frames = [...bss(AP_A, '11:22:33:00:00:01', 5180, 36, 50, 0), ...bss(AP_B, '11:22:33:00:00:02', 5180, 36, 50, 50)];
    const list = analyzeApUtilization(frames);
    const a = list.find((u) => u.apMac === AP_A)!;
    expect(a.neighbors).toHaveLength(1);
    expect(a.neighbors![0].kind).toBe('co-channel');
    expect(a.neighbors![0].overlapPct).toBe(100);
    expect(a.neighbors![0].signalDbm).toBe(-50);
    expect(a.interferencePct!).toBeGreaterThan(0);
    expect(a.selfSharePct!).toBeGreaterThan(0);
    expect(a.selfSharePct!).toBeLessThan(100);
    expect(a.coChannelBssids).toBe(1);
  });

  it('不同信道（20MHz 互不重叠）不算邻区', () => {
    const frames = [...bss(AP_A, '11:22:33:00:00:01', 5180, 36, 30, 0), ...bss(AP_C, '11:22:33:00:00:03', 5220, 44, 30, 30)];
    const a = analyzeApUtilization(frames).find((u) => u.apMac === AP_A)!;
    expect(a.neighbors).toHaveLength(0);
    expect(a.interferencePct).toBe(0);
    expect(a.selfSharePct).toBe(100);
    expect(a.coChannelBssids).toBe(0);
  });

  it('宽信道邻区按部分重叠计入并区分 adjacent', () => {
    const frames = [...bss(AP_A, '11:22:33:00:00:01', 5180, 36, 30, 0, 20), ...bss(AP_C, '11:22:33:00:00:03', 5200, 40, 30, 30, 40)];
    const a = analyzeApUtilization(frames).find((u) => u.apMac === AP_A)!;
    expect(a.neighbors).toHaveLength(1);
    expect(a.neighbors![0].kind).toBe('adjacent');
    expect(a.neighbors![0].overlapPct).toBe(50);
  });

  it('邻区按可见空口时间降序，抢占最多的排在最前', () => {
    const frames = [
      ...bss(AP_A, '11:22:33:00:00:01', 5180, 36, 20, 0),
      ...bss(AP_B, '11:22:33:00:00:02', 5180, 36, 10, 20, 20, 200),
      ...bss(AP_C, '11:22:33:00:00:03', 5180, 36, 40, 30, 20, 700),
    ];
    const a = analyzeApUtilization(frames).find((u) => u.apMac === AP_A)!;
    const nbs = a.neighbors!;
    expect(nbs).toHaveLength(2);
    expect(nbs[0].airtimeMs).toBeGreaterThan(nbs[1].airtimeMs);
    expect(nbs[0].sharePct).toBeGreaterThan(0);
  });
});
