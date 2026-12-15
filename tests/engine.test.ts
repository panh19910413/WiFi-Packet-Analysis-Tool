import { describe, expect, it } from 'vitest';
import { analyzePcap } from '../src/lib/pcap-parser';
import { DEMO_SCENARIOS, buildDemoPcap } from '../src/lib/demo-library';
import { compileFilter } from '../src/lib/anomaly-filter';

describe('demo 场景引擎回归（15 场景 × highlights 全覆盖）', () => {
  for (const sc of DEMO_SCENARIOS) {
    it(`${sc.id} 解析成功且命中声明的异常类型`, async () => {
      const buf = await buildDemoPcap(sc.id);
      const sum = analyzePcap(buf, sc.fileName, buf.byteLength);
      expect(sum.totalFrames).toBeGreaterThan(0);
      for (const h of sc.highlights) {
        expect(sum.anomalies.some((a) => a.type === h), `缺少 ${h}`).toBe(true);
      }
    });
  }
});

describe('WPA3 SAE/OWE 识别', () => {
  it('wpa3-sae-reject 场景产生 sae-reject 异常点', async () => {
    const buf = await buildDemoPcap('wpa3-sae-reject');
    const sum = analyzePcap(buf, 'x.pcap', buf.byteLength);
    expect(sum.anomalies.some((a) => a.type === 'sae-reject')).toBe(true);
  });
  it('deauth-flood 不误报 sae-reject', async () => {
    const buf = await buildDemoPcap('deauth-flood');
    const sum = analyzePcap(buf, 'x.pcap', buf.byteLength);
    expect(sum.anomalies.some((a) => a.type === 'deauth')).toBe(true);
    expect(sum.anomalies.some((a) => a.type === 'sae-reject')).toBe(false);
  });
});

describe('畸形输入容错', () => {
  it('截断 record 不中断整体解析', async () => {
    const good = await buildDemoPcap('deauth-flood');
    const bad = new ArrayBuffer(good.byteLength + 16);
    new Uint8Array(bad).set(new Uint8Array(good), 0);
    const dv = new DataView(bad);
    let off = good.byteLength;
    dv.setUint32(off, 0x0a0b0c0d, false); off += 4;
    dv.setUint32(off, 0, true); off += 4;
    dv.setUint32(off, 60000, true); off += 4;
    dv.setUint32(off, 60000, true);
    const sum = analyzePcap(bad, 'bad.pcap', bad.byteLength);
    expect(sum.totalFrames).toBeGreaterThan(0);
  });
  it('空 buffer 抛错但不崩溃进程', () => {
    expect(() => analyzePcap(new ArrayBuffer(4), 'tiny.pcap', 4)).toThrow();
  });
});

describe('过滤表达式内核', () => {
  const mk = (o: Record<string, unknown> = {}) => ({
    id: 'A1', flowId: 'F1', frameIndex: 10, type: 'dns-error', severity: 'warning',
    title: 'DNS 解析失败', conclusion: '', evidence: 'dns fail example.com',
    contextStart: 1, contextEnd: 20, tsMs: new Date(2026, 0, 1, 12, 3, 4, 500).getTime(), ...o,
  }) as never;
  const cases: Array<[string, boolean]> = [
    ['', true], ['sev=critical', false], ['sev=warning', true], ['type=dns', true],
    ['frame>=10', true], ['frame<10', false], ['time>12:03:04', true], ['time<12:03:04', false],
    ['sev=warning and type=dns', true], ['sev=critical or type=dns', true], ['text~example', true],
  ];
  for (const [src, want] of cases) {
    it(`\`${src || '(空)'}\` → ${want}`, () => {
      const r = compileFilter(src);
      expect(r.ok).toBe(true);
      expect(r.test!(mk())).toBe(want);
    });
  }
  it('非法语法返回错误而非崩溃', () => {
    for (const bad of ['sev=', 'bogus=1', 'type=dns foo']) {
      const r = compileFilter(bad);
      expect(r.ok, bad).toBe(false);
      expect(r.error).toBeTruthy();
    }
  });
});
