// ============ 诊断结论可信度 + 完整诊断报告 ============
// 定位要求：工程师要能把结论直接拿去汇报。因此这里验证两条硬约束：
//   1. 每条异常点都必须带「可信度 / 依据帧 / 误报风险」，且 37 类异常的风险说明无遗漏；
//   2. 导出的单文件报告必须包含结论、依据帧、时间线、AP 压力与口径局限，且抓包里的
//      不可信字符串（SSID/域名/Service）必须转义——报告是要转发出去的，不能带 XSS。
// 验证手段：构造用例（可控地造出量化结论与单帧结论）+ 真实抓包 wpa-Induction.pcap（缺样本则跳过）。
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { detectAnomalies } from '../src/lib/diagnostics';
import { buildHtmlReport } from '../src/lib/html-report';
import { FALSE_POSITIVE_RISK, riskOf } from '../src/lib/protocol-basis';
import { FRAME_STATUS_META } from '../src/types/pcap';
import type { ApUtilization, AnalysisSummary, AnomalyPoint, FrameStatus, PcapFrame, StaApFlow } from '../src/types/pcap';
import { analyzePcap } from '../src/lib/pcap-parser';

const AP_A = 'aa:bb:cc:00:00:0a';
const AP_B = 'aa:bb:cc:00:00:0b';
const STA_A = '11:22:33:00:00:01';
const STA_B = '11:22:33:00:00:02';

function frame(o: Partial<PcapFrame> & { index: number; tsMs: number }): PcapFrame {
  return { offset: 0, capturedLen: 400, originalLen: 400, linktype: 127, status: [], ...o } as PcapFrame;
}

/** 造 BSS 下行数据帧序列；窗口必须真实跨过 1s，否则利用率按 1s 兜底后结论口径不可比 */
function bss(ap: string, sta: string, n: number, stepMs: number, rateKbps: number, status: FrameStatus[] = []): PcapFrame[] {
  return Array.from({ length: n }, (_, i) =>
    frame({
      index: 0, tsMs: i * stepMs, fcType: 2, dir: 'dl',
      apMac: ap, staMac: sta, addr1: sta, addr2: ap, addr3: ap,
      channelFreqMHz: 5180, channel: 36, chanWidthMHz: 20,
      originalLen: 1400, capturedLen: 1400, rateKbps, signalDbmHint: -50, band: '5G',
      status: [...status],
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
  return { anomalies, flows, frames };
}

function summaryOf(frames: PcapFrame[], flows: StaApFlow[], anomalies: AnomalyPoint[], fileName = 'constructed.pcap'): AnalysisSummary {
  return {
    fileName, fileSize: frames.length * 400, linktype: 127,
    captureStart: frames[0]?.tsMs ?? 0, captureEnd: frames[frames.length - 1]?.tsMs ?? 0,
    totalFrames: frames.length, parsedFrames: frames.length,
    frames, flows, anomalies, warnings: [],
  };
}

const fakeAp: ApUtilization = {
  apMac: AP_A, ssid: 'Lab-5G', channel: 36, band: '5G',
  airtimeUtilPct: 62.5, retryPct: 8.2, fairnessIndex: 0.91,
  assocStas: 2, mgmtOverheadPct: 3.1, throughputKbps: 48000,
  coChannelBssids: 1, interferencePct: 17.4, selfSharePct: 78.2,
  grade: 'busy', timeline: [[0, 40], [1000, 62.5]], windowReliable: false,
};

describe('可信度：结论必须自证「有多硬」', () => {
  it('量化结论（邻区抢占）判为高可信，依据帧从中心帧开始且带误报风险', () => {
    const { anomalies } = run([...bss(AP_A, STA_A, 600, 2, 60000), ...bss(AP_B, STA_B, 600, 2, 60000)]);
    const hit = anomalies.find((a) => a.type === 'co-channel-contention');
    expect(hit).toBeTruthy();
    expect(hit!.confidence).toBe('high');
    // 依据帧可逐帧回溯：中心帧排第一，且绝不超出上下文窗口
    expect(hit!.evidenceFrames?.[0]).toBe(hit!.frameIndex);
    expect(hit!.evidenceFrames!.length).toBeGreaterThan(1);
    for (const idx of hit!.evidenceFrames!) {
      expect(idx).toBeGreaterThanOrEqual(hit!.contextStart);
      expect(idx).toBeLessThanOrEqual(hit!.contextEnd);
    }
    // 量化证据必须真的带数字，而不是套用通用描述
    expect(hit!.evidence).toMatch(/\d/);
    expect(hit!.riskNote).toContain('下界');
  });

  it('单帧字段命中的结论不会被说成高可信，但必须有风险说明', () => {
    const { anomalies } = run(bss(AP_A, STA_A, 200, 10, 54000, ['retransmit']));
    const hit = anomalies.find((a) => a.type === 'retransmit');
    expect(hit).toBeTruthy();
    expect(['low', 'medium']).toContain(hit!.confidence);
    expect(hit!.riskNote && hit!.riskNote.length).toBeGreaterThan(10);
    expect(hit!.evidenceFrames?.length).toBeGreaterThan(0);
  });

  it('全部异常类型都登记了误报风险，且文案不是占位符', () => {
    const all = Object.keys(FRAME_STATUS_META) as FrameStatus[];
    // 类型表是唯一真相（RECORD<FrameStatus, string> 已强制全覆盖，这里再兜一层运行时校验，
    // 防止有人把某类名从 union 里删掉却没同步清理风险表）
    expect(all.length).toBeGreaterThanOrEqual(37);
    for (const t of all) {
      const r = riskOf(t);
      expect(r, `缺误报风险：${t}`).toBeTruthy();
      expect(r!.length).toBeGreaterThan(20);
    }
    expect(Object.keys(FALSE_POSITIVE_RISK)).toEqual(expect.arrayContaining(all));
  });

  it('短窗口的利用率结论不强转成高可信（窄样本不能当拥塞证据）', () => {
    const { anomalies } = run(bss(AP_A, STA_A, 12, 1, 6000));
    // 样本不足时应落到待复核，而不是给一句「高可信」让人误以为可以直接引用
    for (const a of anomalies) {
      if (a.confidence === 'high') expect(a.evidence).toContain('邻区');
    }
  });
});

describe('完整诊断报告：可转发、可打印、可追溯', () => {
  it('报告包含结论、依据帧、时间线、AP 压力、误报风险与口径局限', async () => {
    const { anomalies, flows, frames } = run([...bss(AP_A, STA_A, 600, 2, 60000), ...bss(AP_B, STA_B, 600, 2, 60000)]);
    const blob = buildHtmlReport({
      summary: summaryOf(frames, flows, anomalies),
      anomalies,
      utilization: [fakeAp],
      events: [
        {
          id: 'E1', flowId: flows[0].id, type: 'co-channel-contention', severity: 'warning', state: 'closed',
          startMs: frames[0].tsMs, endMs: frames[0].tsMs + 1200, durationMs: 1200,
          anomalyIds: [anomalies[0].id], frameStart: 1, frameEnd: frames.length,
          peakMs: 12, peakAtMs: frames[0].tsMs, apMac: AP_A, staMac: STA_A,
          summary: '邻区 AP 抢占介质 17.4%', peakLabel: '邻区份额', peakUnit: '%',
        },
      ],
      decrypted: { decrypted: 0, encrypted: 0 },
    });
    const html = await blob.text();
    expect(blob.type).toContain('text/html');
    expect(html).toContain('诊断结论');
    expect(html).toContain('事件时间线');
    expect(html).toContain('AP 资源利用率');
    expect(html).toContain('结论依据与误报风险');
    expect(html).toContain('口径与局限');
    // 依据帧要真的出现帧号，而不是只有一句文字结论
    expect(html).toContain(`#${anomalies[0].frameIndex}`);
    expect(html).toContain('误报风险');
    // 事件时间线里的摘要与 AP 表数据都要落到报告上
    expect(html).toContain('邻区 AP 抢占介质 17.4%');
    expect(html).toContain('Lab-5G');
    expect(html).toContain('短窗口');
  });

  it('抓包里的不可信字符串必须转义（报告会被转发出去）', async () => {
    const { anomalies, flows, frames } = run(bss(AP_A, STA_A, 200, 10, 54000, ['retransmit']));
    const html = await buildHtmlReport({
      summary: summaryOf(frames, flows, anomalies, '<img src=x onerror=alert(1)>.pcap'),
      anomalies,
      utilization: [{ ...fakeAp, ssid: '<script>alert("xss")</script>' }],
      events: [],
    }).text();
    expect(html).not.toContain('<script>alert');
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('&lt;script&gt;');
  });

  it('无异常时报告给出明确空态，而不是空白表格', async () => {
    // 直接给空异常集：检测引擎即使没有显式 status 也会给出聚合率类结论（如 ampdu-disabled），
    // 那属于正常发现，不适合用来验证「零结论」的空态分支
    const { flows, frames } = run(bss(AP_A, STA_A, 40, 30, 54000));
    const html = await buildHtmlReport({
      summary: summaryOf(frames, flows, []), anomalies: [], utilization: [], events: [],
    }).text();
    expect(html).toContain('未发现需要处置的异常');
    expect(html).toContain('没有异常点');
    expect(html).toContain('无异常类型需要追溯依据');
  });
});

describe('真实抓包：可信度与报告在非合成数据上成立', () => {
  const p = '/home/project/tmp/real/wpa-Induction.pcap';
  it('wpa-Induction 的每条结论都有依据帧与误报风险，报告可生成', async () => {
    if (!existsSync(p)) {
      console.warn('[skip] 缺真实抓包', p);
      return;
    }
    const b = readFileSync(p);
    const buf = b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
    const s = analyzePcap(buf, 'wpa-Induction.pcap', buf.byteLength);
    expect(s.anomalies.length).toBeGreaterThan(0);
    for (const a of s.anomalies) {
      expect(a.confidence, `${a.type} 缺可信度`).toBeTruthy();
      expect(a.evidenceFrames?.length, `${a.type} 缺依据帧`).toBeGreaterThan(0);
      expect(a.riskNote, `${a.type} 缺误报风险`).toBeTruthy();
    }
    const html = await buildHtmlReport({ summary: s, anomalies: s.anomalies, utilization: [] }).text();
    expect(html).toContain('wpa-Induction.pcap');
    expect(html).toContain('依据帧');
    console.log('[可信度] 真实抓包异常点=%d 高可信=%d', s.anomalies.length, s.anomalies.filter((a) => a.confidence === 'high').length);
  });
});
