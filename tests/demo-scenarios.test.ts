import { describe, it, expect } from 'vitest';
import { DEMO_SCENARIOS, buildDemoPcap } from '../src/lib/demo-library';
import { analyzePcap } from '../src/lib/pcap-parser';

/**
 * 演示场景是「拖入 pcap 后全链路可用」的最小可信样本。
 * 任何场景出现 0 帧、或声明的高亮异常未命中，都说明解析/诊断链路退化，
 * 用户点进去只会看到空面板，必须在 CI 里挡住。
 * 注意：扫描类场景（beacon-probe）只有管理帧，没有 STA 数据流属正常，不能强求 flows>0。
 */
describe('演示场景逐个可解析', () => {
  const results: { id: string; frames: number; flows: number; anomalies: number }[] = [];

  it('场景清单非空', () => {
    expect(DEMO_SCENARIOS.length).toBeGreaterThan(0);
  });

  for (const sc of DEMO_SCENARIOS) {
    it(`${sc.id} 解析后非空且高亮异常命中`, async () => {
      const buf = await buildDemoPcap(sc.id);
      expect(buf, `${sc.id} 未生成 pcap`).toBeTruthy();
      const s = analyzePcap(buf!, sc.fileName, buf!.byteLength);
      results.push({ id: sc.id, frames: s.totalFrames, flows: s.flows.length, anomalies: s.anomalyTotal });
      expect(s.totalFrames, `${sc.id} 帧数为 0`).toBeGreaterThan(0);
      // 声明的关键异常必须真的命中，否则演示场景名不副实
      for (const hl of sc.highlights) {
        const hit = s.anomalies.some((a) => a.type === hl);
        expect(hit, `${sc.id} 未产生高亮异常 ${hl}（现有 ${[...new Set(s.anomalies.map((a) => a.type))].join(',')}）`).toBe(true);
      }
    });
  }

  it('全库至少 20 个场景能产出数据流', async () => {
    // 等待上面的循环跑完后统一断言（vitest 顺序执行同文件用例）
    const withFlows = results.filter((r) => r.flows > 0);
    expect(results.length).toBe(DEMO_SCENARIOS.length);
    expect(withFlows.length, `仅 ${withFlows.length}/${results.length} 个场景有数据流`).toBeGreaterThanOrEqual(20);
  });
});
