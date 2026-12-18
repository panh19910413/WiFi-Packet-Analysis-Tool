import { describe, it, expect } from 'vitest';
import { analyzeApUtilization } from '../src/lib/ap-utilization';
import type { PcapFrame } from '../src/types/pcap';

function frame(o: Partial<PcapFrame> & { index: number; tsMs: number }): PcapFrame {
  return { offset: 0, capturedLen: 100, originalLen: 100, linktype: 127, status: [], ...o } as PcapFrame;
}

const AP = 'aa:bb:cc:dd:ee:01';
const STA_SLOW = '11:22:33:44:55:01';
const STA_FAST = '11:22:33:44:55:02';

/** 构造：一个慢速小包 STA + 一个高速大包 STA，交替发送 */
function buildFrames(retrySlow = false, withAck = false): PcapFrame[] {
  const out: PcapFrame[] = [];
  let i = 0;
  for (let n = 0; n < 300; n++) {
    out.push(frame({
      index: i, tsMs: i * 2, fcType: 2, dir: 'ul',
      apMac: AP, staMac: STA_SLOW, addr1: AP, addr2: STA_SLOW,
      originalLen: 100, capturedLen: 100, rateKbps: 6000, retry: retrySlow,
    }));
    i++;
    out.push(frame({
      index: i, tsMs: i * 2, fcType: 2, dir: 'ul',
      apMac: AP, staMac: STA_FAST, addr1: AP, addr2: STA_FAST,
      originalLen: 1200, capturedLen: 1200, rateKbps: 144000,
    }));
    i++;
    if (withAck) {
      out.push(frame({ index: i, tsMs: i * 2, fcType: 1, addr1: AP, originalLen: 14, capturedLen: 14 }));
      i++;
    }
  }
  return out;
}

describe('空口时间精算与 per-STA 份额', () => {
  const [u] = analyzeApUtilization(buildFrames());

  it('低速小包比高速大包吃掉更多空口时间', () => {
    const slow = u.fairnessBasis!.find((b) => b.staMac === STA_SLOW)!;
    const fast = u.fairnessBasis!.find((b) => b.staMac === STA_FAST)!;
    expect(slow.airtimeMs).toBeGreaterThan(fast.airtimeMs);
    // 单帧平均占用（µs）反映「包贵不贵」：100B@6Mbps 明显高于 1200B@144Mbps
    expect(slow.avgFrameUs).toBeGreaterThan(fast.avgFrameUs);
  });

  it('per-STA 份额合计 100%，公平性按空口时间计算而非帧数', () => {
    const sum = u.fairnessBasis!.reduce((n, b) => n + b.sharePct, 0);
    expect(sum).toBeGreaterThan(99);
    expect(sum).toBeLessThan(101);
    // 两 STA 帧数相同但空口时间不同 → 严格小于 1
    expect(u.fairnessIndex).toBeLessThan(1);
  });

  it('空口预算四分解与空闲合计 100%', () => {
    const b = u.airtimeBudget!;
    const total = b.dataPct + b.retryPct + b.mgmtPct + b.ctrlPct + b.idlePct;
    expect(total).toBeGreaterThan(99);
    expect(total).toBeLessThan(101);
    expect(b.retryPct).toBe(0);
  });

  it('重传帧按两次发送计，抬高重传段占比', () => {
    const [r] = analyzeApUtilization(buildFrames(true));
    expect(r.airtimeBudget!.retryPct).toBeGreaterThan(0);
    expect(r.airtimeUtilPct).toBeGreaterThan(u.airtimeUtilPct);
  });

  it('控制帧按 RA 归属到 BSS，不被丢弃', () => {
    const [c] = analyzeApUtilization(buildFrames(false, true));
    expect(c.airtimeBudget!.ctrlPct).toBeGreaterThan(0);
  });
});
