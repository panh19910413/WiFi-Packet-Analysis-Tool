// ============ PS-Poll 帧类型回归 ============
// 规范中 PS-Poll 是控制帧 type=1/subtype=10（FC=0xA4），不是管理帧 type=0/subtype=6（0x60）。
// 旧实现解析、超时检测、演示合成三处一起写 0x60：真实抓包恒不命中，
// 只有「合成侧同样写错」的演示场景能自证，规则与数据一起失真。
import { describe, expect, it } from 'vitest';
import { analyzePcap, getFrameBytes } from '../src/lib/pcap-parser';
import { buildDemoPcap } from '../src/lib/demo-library';
import { dissectFrame } from '../src/lib/dissect';

async function load() {
  const buf = (await buildDemoPcap('ps-poll-stall'))!;
  const sum = analyzePcap(buf, 'demo_ps_poll_stall.pcap', buf.byteLength);
  return { buf, sum };
}

describe('PS-Poll 控制帧识别', () => {
  it('解析侧按 type=1/subtype=10 识别，并补全地址归属', async () => {
    const { sum } = await load();
    const polls = sum.frames.filter((f) => f.fcType === 1 && f.subtype === 10);
    expect(polls.length).toBeGreaterThan(0);
    for (const f of polls) {
      expect(f.serviceHint).toBe('802.11 PS-Poll');
      expect(f.dir).toBe('ul');
      expect(f.apMac).toBeTruthy();
      expect(f.staMac).toBeTruthy();
      expect(f.staMac).not.toBe(f.apMac);
    }
  });

  it('不会有管理帧被误标成 PS-Poll', async () => {
    const { sum } = await load();
    const mislabeled = sum.frames.filter((f) => f.fcType !== 1 && f.serviceHint === '802.11 PS-Poll');
    expect(mislabeled).toEqual([]);
    // 场景里故意混入规范外的管理帧 subtype 7，它必须走 unknown-mgmt 而不是 PS-Poll
    const odd = sum.frames.filter((f) => f.fcType === 0 && f.subtype === 7);
    for (const f of odd) expect(f.status).toContain('unknown-mgmt');
  });

  it('PS-Poll 后 1s 无下行响应产出 ps-poll-timeout', async () => {
    const { sum } = await load();
    const timedOut = sum.frames.filter((f) => f.status.includes('ps-poll-timeout'));
    expect(timedOut.length).toBeGreaterThan(0);
    for (const f of timedOut) {
      expect(f.fcType).toBe(1);
      expect(f.subtype).toBe(10);
    }
    // AnomalyPoint 的字段名是 type，不是 status（帧上是 status 数组）
    expect(sum.anomalies.some((a) => a.type === 'ps-poll-timeout')).toBe(true);
  });

  it('协议树把该帧标成 Control · PS-Poll（subtype 表按 st-4 对齐）', async () => {
    const { buf, sum } = await load();
    const poll = sum.frames.find((f) => f.fcType === 1 && f.subtype === 10)!;
    const bytes = getFrameBytes(buf, poll)!;
    const tree = dissectFrame(poll, bytes);
    expect(tree.layers.some((l) => l.includes('Control') && l.includes('PS-Poll'))).toBe(true);
    expect(tree.layers.some((l) => l.includes('CF-End'))).toBe(false);
  });
});
