// ============ 四条核心视图链路回归（流分析 / 异常诊断 / 协议树 / AP 利用率）============
// 目的：不只验证「能解析出帧」，而是验证各视图真正拿到的数据非空且自洽——
// 载入后空白、数据对不上、点了没反应，最终都会表现为这里的断言失败。
import { describe, expect, it } from 'vitest';
import { analyzePcap, getFrameBytes } from '../src/lib/pcap-parser';
import { buildDemoPcap, DEMO_SCENARIOS } from '../src/lib/demo-library';
import { dissectFrame } from '../src/lib/dissect';
import { analyzeApUtilization } from '../src/lib/ap-utilization';

/** 需要有真实数据流（不只是管理帧）的场景 */
const DATA_SCENARIOS = [
  'tcp-retransmit',
  'weak-signal',
  'co-channel-interference',
  'multi-sta-audio-saturated',
  'wifi7-6g-mlo-stall',
];

describe('视图链路：流分析 + 异常诊断', () => {
  for (const id of DATA_SCENARIOS) {
    it(`${id} 有流、有异常、流归属合法`, async () => {
      const buf = await buildDemoPcap(id);
      const sum = analyzePcap(buf!, `${id}.pcap`, buf!.byteLength);
      console.log(
        `[views-chain] ${id} 帧=${sum.totalFrames} 流=${sum.flows.length} 异常=${sum.anomalies.length} 信道=${sum.channels?.length ?? 0}`,
      );
      expect(sum.totalFrames).toBeGreaterThan(0);
      expect(sum.flows.length).toBeGreaterThan(0);
      expect(sum.anomalies.length).toBeGreaterThan(0);
      for (const f of sum.flows) {
        // 流必须挂到真实 AP 上：广播/组播地址曾被误当 BSSID，造出伪 AP 与伪流
        expect(f.apMac, `${id} 流 ${f.id} 的 apMac 非法`).toMatch(/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/);
        expect(f.apMac).not.toBe('FF:FF:FF:FF:FF:FF');
      }
      // 异常点必须带结论与上下文，否则异常表点了只会展开空白
      for (const a of sum.anomalies.slice(0, 20)) {
        expect(a.title, `${id} 异常 ${a.type} 缺标题`).toBeTruthy();
        expect(a.conclusion, `${id} 异常 ${a.type} 缺结论`).toBeTruthy();
        expect(a.contextEnd).toBeGreaterThanOrEqual(a.contextStart);
      }
    });
  }
});

describe('视图链路：协议树解码', () => {
  it('数据帧能解出 IPv4/TCP 等上层协议', async () => {
    const buf = await buildDemoPcap('tcp-retransmit');
    const sum = analyzePcap(buf!, 'tcp.pcap', buf!.byteLength);
    const dataFrames = sum.frames.filter((f) => f.fcType === 2);
    expect(dataFrames.length).toBeGreaterThan(0);
    const decoded = dataFrames.map((f) => {
      const bytes = getFrameBytes(buf!, f);
      return bytes ? dissectFrame(f, bytes) : null;
    }).filter(Boolean) as ReturnType<typeof dissectFrame>[];
    const withL3 = decoded.filter((d) => d.layers.some((l) => /IPv4|IPv6|ARP/.test(l)));
    console.log(
      `[views-chain] 协议树：数据帧=${dataFrames.length} 解码=${decoded.length} 含三层=${withL3.length} 首帧层=${decoded[0]?.layers.join(' > ')}`,
    );
    expect(decoded.length).toBe(dataFrames.length);
    expect(withL3.length).toBeGreaterThan(0);
    expect(decoded[0].fields.length).toBeGreaterThan(3);
    expect(decoded[0].layers.some((l) => l.startsWith('IEEE 802.11'))).toBe(true);
  });

  it('应用层场景能解出 DNS / HTTP', async () => {
    for (const [id, expectLayer] of [['dns-fail', 'DNS'], ['http-error', 'HTTP']] as const) {
      const buf = await buildDemoPcap(id);
      const sum = analyzePcap(buf!, `${id}.pcap`, buf!.byteLength);
      const layers = sum.frames
        .filter((f) => f.fcType === 2)
        .map((f) => {
          const b = getFrameBytes(buf!, f);
          return b ? dissectFrame(f, b) : null;
        })
        .filter(Boolean)
        .flatMap((d) => d!.layers);
      console.log(`[views-chain] ${id} 层=${[...new Set(layers)].join(',')}`);
      expect(layers.some((l) => l.includes(expectLayer)), `${id} 未解出 ${expectLayer}`).toBe(true);
    }
  });
});

describe('视图链路：AP 资源利用率', () => {
  it('多 AP 场景按 BSSID 聚合，利用率在合理区间', async () => {
    const buf = await buildDemoPcap('co-channel-interference');
    const sum = analyzePcap(buf!, 'co.pcap', buf!.byteLength);
    const util = analyzeApUtilization(sum.frames as never);
    console.log(
      `[views-chain] 利用率 ${util.length} 个 BSS：` +
        util.map((u) => `${u.apMac}/ch${u.channel ?? '?'}=${u.airtimeUtilPct}%(邻区${u.interferencePct ?? 0}%)`).join(' '),
    );
    expect(util.length).toBeGreaterThanOrEqual(2);
    for (const u of util) {
      expect(u.airtimeUtilPct).toBeGreaterThan(0);
      expect(u.airtimeUtilPct).toBeLessThanOrEqual(100);
    }
  });

  it('饱和场景给出 ≥85% 的介质占用与邻区抢占份额', async () => {
    const buf = await buildDemoPcap('multi-sta-audio-saturated');
    const sum = analyzePcap(buf!, 'sat.pcap', buf!.byteLength);
    const util = analyzeApUtilization(sum.frames as never);
    const worst = util.reduce((a, b) => ((a.interferencePct ?? 0) > (b.interferencePct ?? 0) ? a : b));
    console.log(
      `[views-chain] 饱和最严重 BSS=${worst.apMac} 自身=${worst.airtimeUtilPct}% 邻区=${worst.interferencePct}% 邻区数=${worst.neighbors?.length ?? 0}`,
    );
    expect((worst.airtimeUtilPct ?? 0) + (worst.interferencePct ?? 0)).toBeGreaterThanOrEqual(85);
    expect(worst.neighbors?.length ?? 0).toBeGreaterThan(0);
  });
});

describe('视图链路：Radiotap 信号强度合法', () => {
  it('全部场景的 RSSI 落在 [-95, 0] dBm，无 -1/-100 垃圾值', async () => {
    for (const sc of DEMO_SCENARIOS) {
      const buf = await buildDemoPcap(sc.id);
      if (!buf) continue;
      const sum = analyzePcap(buf, `${sc.id}.pcap`, buf.byteLength);
      const sigs = sum.frames.map((f) => f.signalDbmHint).filter((v): v is number => v !== undefined);
      for (const s of sigs) {
        expect(s, `${sc.id} RSSI ${s} 越界`).toBeLessThanOrEqual(0);
        expect(s, `${sc.id} RSSI ${s} 越界`).toBeGreaterThanOrEqual(-95);
        expect(s === -1 || s === -100, `${sc.id} 出现垃圾 RSSI ${s}`).toBe(false);
      }
    }
  });
});
