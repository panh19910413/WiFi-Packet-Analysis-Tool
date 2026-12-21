// ============ WiFi 音频设备数据集端到端测试 ============
// 场景：无线音频设备（如 AirPlay / Sonos / 会议麦克风）典型空口特征
//   1. 上行：麦克风 PCM 分片，固定帧长、稳定周期（20ms 一包）
//   2. 下行：播放流，固定帧长、稳定周期（10ms 一包）
//   3. 双向：控制/心跳 UDP 端口对稳定
//   4. 故障段：周期性套包（Δt 抖动 >60ms）+ retry 帧
// 验证链路：合成 pcap → parsePcap → 目标组 → 周期流 → Δt 指标 → 事件 → 切片 → verify
import { describe, it, expect } from 'vitest';
import { analyzePcap } from '@/lib/pcap-parser';
import { buildFrame, assemble, type FSeq } from '@/lib/demo-synth';
import { detectTargetGroups, groupSummary } from '@/lib/target-group';
import { detectStreamPatterns } from '@/lib/stream-pattern';
import { computeDeltaMetrics, gradeDelta } from '@/lib/metrics';
import { buildEvents } from '@/lib/event-engine';
import { buildSliceWindows } from '@/lib/event-slice';
import { analysisRootDir, timelineName } from '@/lib/archive-tree';
import { verifyArchive } from '@/lib/verify';
import { detectAnomalies } from '@/lib/diagnostics';

// 音频设备拓扑：一台 AP 下挂 2 个音频终端
const AP = '9C:2F:71:A4:5D:0B';
const SPEAKER = 'A4:83:E7:2B:1C:9F';   // 音箱（下行播放为主）
const MIC = 'D0:C5:D3:F1:88:2A';       // 麦克风（上行采集为主）
const GW = '10.0.0.5';
const SPEAKER_IP = '192.168.1.20';
const MIC_IP = '192.168.1.21';
// 音频设备固定端口：RTP 媒体流 + 控制通道
const RTP_PORT = 5004;
const CTRL_PORT = 7000;

/** 构造音频设备数据集：正常段 + 套包故障段 */
function buildAudioDataset(): ArrayBuffer {
  const seq: FSeq = [];
  const t0 = 0;

  // ---- 段 1：正常播放流（下行 10ms 周期，固定 172B 载荷）----
  for (let i = 0; i < 60; i++) {
    seq.push({
      dt: i === 0 ? t0 : 0.01,
      f: {
        dir: 'dl', sta: SPEAKER, ap: AP,
        srcIP: GW, dstIP: SPEAKER_IP,
        sport: RTP_PORT, dport: 6000,
        udp: true, payload: 172,
      },
    });
  }

  // ---- 段 2：正常采集流（上行 20ms 周期，固定 160B 载荷）----
  for (let i = 0; i < 40; i++) {
    seq.push({
      dt: 0.02,
      f: {
        dir: 'ul', sta: MIC, ap: AP,
        srcIP: MIC_IP, dstIP: GW,
        sport: 6100, dport: RTP_PORT,
        udp: true, payload: 160,
      },
    });
  }

  // ---- 段 3：控制心跳（双向 UDP，稳定 100ms）----
  for (let i = 0; i < 20; i++) {
    const up = i % 2 === 0;
    seq.push({
      dt: 0.1,
      f: {
        dir: up ? 'ul' : 'dl', sta: SPEAKER, ap: AP,
        srcIP: up ? SPEAKER_IP : GW, dstIP: up ? GW : SPEAKER_IP,
        sport: up ? CTRL_PORT : CTRL_PORT + 1, dport: up ? CTRL_PORT + 1 : CTRL_PORT,
        udp: true, payload: 48,
      },
    });
  }

  // ---- 段 4：套包故障段（下行播放流出现 80ms 卡顿 + retry）----
  for (let i = 0; i < 30; i++) {
    // 每 5 包出现一次 80ms 卡顿（>60ms 确认口径）
    const dt = i % 5 === 4 ? 0.08 : 0.01;
    seq.push({
      dt,
      f: {
        dir: 'dl', sta: SPEAKER, ap: AP,
        srcIP: GW, dstIP: SPEAKER_IP,
        sport: RTP_PORT, dport: 6000,
        udp: true, payload: 172,
        retry: i % 7 === 3, // 周期性重传
      },
    });
  }

  return assemble(seq);
}

describe('WiFi 音频设备数据集：端到端链路', () => {
  const buf = buildAudioDataset();
  const summary = analyzePcap(buf, 'audio-device.pcap', buf.byteLength);

  it('解析成功且帧数符合预期', () => {
    expect(summary.totalFrames).toBe(150); // 60 + 40 + 20 + 30
    expect(summary.parsedFrames).toBe(150);
    expect(summary.frames.length).toBe(150);
  });

  it('目标组定位：识别出唯一 AP 与两个音频终端', () => {
    const groups = detectTargetGroups(summary.frames);
    expect(groups.length).toBeGreaterThanOrEqual(1);
    const g = groups[0];
    expect(g.bssid).toBe(AP);
    expect(g.stas.length).toBe(2);
    const macs = g.stas.map((s) => s.mac).sort();
    expect(macs).toEqual([SPEAKER, MIC].sort());
    // 无握手 → 模式 B（仅观测）
    expect(g.mode).toBe('B');
    expect(groupSummary(g)).toContain('模式 B');
  });

  it('周期流识别：模式 A 识别出 RTP 媒体流与控制心跳', () => {
    const ps = detectStreamPatterns(summary.frames);
    const modeA = ps.filter((p) => p.mode === 'A');
    expect(modeA.length).toBeGreaterThanOrEqual(2);
    // 播放流周期 10ms
    const play = modeA.find((p) => p.periodMs === 10);
    expect(play).toBeDefined();
    expect(play!.detector).toBe('udp.stream');
    // 采集流周期 20ms
    const cap = modeA.find((p) => p.periodMs === 20);
    expect(cap).toBeDefined();
    // 控制心跳周期 100ms 且双向
    const ctrl = modeA.find((p) => p.periodMs === 100);
    expect(ctrl).toBeDefined();
    expect(ctrl!.bidirectional).toBe(true);
  });

  it('Δt 指标：故障段识别出确认套包', () => {
    // 取音箱下行帧（含 80ms 卡顿段）
    const dl = summary.frames.filter((f) => f.staMac === SPEAKER && f.dir === 'dl');
    expect(dl.length).toBeGreaterThan(50);
    const m = computeDeltaMetrics(dl, 10);
    expect(m.confirmed).toBeGreaterThan(0); // 80ms 卡顿 > 60ms
    expect(m.excluded).toBeGreaterThan(0);  // retry 被剔除
    const g = gradeDelta(m);
    expect(g.level).toBe('confirmed');
    expect(g.text).toContain('确认套包');
  });

  it('事件状态机：异常点聚合为带生命周期的事件', () => {
    const anomalies = detectAnomalies(summary.frames, summary.flows, new Map(summary.frames.map((f) => [f.index, f])), buf).points;
    expect(anomalies.length).toBeGreaterThan(0);
    const events = buildEvents(anomalies);
    expect(events.length).toBeGreaterThan(0);
    // 每个事件都有合法生命周期状态
    for (const e of events) {
      expect(['open', 'closed', 'merged', 'escalated', 'orphan']).toContain(e.state);
      expect(e.endMs).toBeGreaterThanOrEqual(e.startMs);
      expect(e.frameStart).toBeLessThanOrEqual(e.frameEnd);
    }
  });

  it('事件切片：窗口最短 1s 且帧索引有效', () => {
    const anomalies = detectAnomalies(summary.frames, summary.flows, new Map(summary.frames.map((f) => [f.index, f])), buf).points;
    const events = buildEvents(anomalies);
    const windows = buildSliceWindows(events, summary.frames);
    expect(windows.length).toBeGreaterThan(0);
    const maxIdx = Math.max(...summary.frames.map((f) => f.index));
    for (const w of windows) {
      expect(w.endMs - w.startMs).toBeGreaterThanOrEqual(1000);
      for (const idx of w.frameIndexes) {
        expect(idx).toBeGreaterThanOrEqual(1);
        expect(idx).toBeLessThanOrEqual(maxIdx);
      }
    }
  });

  it('目录归档命名：音频设备抓包生成可排序根目录', () => {
    const dir = analysisRootDir('audio-device.pcap', summary.captureStart);
    expect(dir).toMatch(/^audio-device_\d{8}-\d{6}$/);
    const n1 = timelineName(summary.captureStart, 'critical', 'bunching', 'json');
    const n2 = timelineName(summary.captureStart + 1000, 'critical', 'bunching', 'json');
    expect(n1 < n2).toBe(true);
  });

  it('verify 五项门禁：完整数据集全部通过', () => {
    const anomalies = detectAnomalies(summary.frames, summary.flows, new Map(summary.frames.map((f) => [f.index, f])), buf).points;
    const events = buildEvents(anomalies);
    const windows = buildSliceWindows(events, summary.frames);
    const r = verifyArchive({
      summary,
      events,
      slices: windows,
      manifest: windows.map((w, i) => ({ path: `slices/${i}.pcap`, bytes: 100, sha256: 'x' })),
      expectedArtifacts: windows.length,
      reportsOk: true,
      readableSlices: windows.length,
    });
    expect(r.coverage.ok).toBe(true);
    expect(r.events.ok).toBe(true);
    expect(r.slices.ok).toBe(true);
    expect(r.manifest.ok).toBe(true);
    expect(r.pass).toBe(true);
  });
});

describe('WiFi 音频设备数据集：边界与鲁棒性', () => {
  it('纯静音（无帧）不崩溃', () => {
    const empty = assemble([]);
    const s = analyzePcap(empty, 'silence.pcap', empty.byteLength);
    expect(s.totalFrames).toBe(0);
    expect(detectTargetGroups(s.frames)).toHaveLength(0);
    expect(detectStreamPatterns(s.frames)).toHaveLength(0);
    expect(buildEvents(detectAnomalies(s.frames, s.flows, new Map(s.frames.map((f) => [f.index, f])), empty).points)).toHaveLength(0);
  });

  it('单帧不误判为周期流', () => {
    const one = assemble([{ dt: 0, f: { dir: 'dl', sta: SPEAKER, ap: AP, srcIP: GW, dstIP: SPEAKER_IP, sport: RTP_PORT, dport: 6000, udp: true, payload: 172 } }]);
    const s = analyzePcap(one, 'one.pcap', one.byteLength);
    expect(detectStreamPatterns(s.frames)).toHaveLength(0);
  });

  it('多 AP 混杂时按帧量正确排序候选组', () => {
    const seq: FSeq = [];
    const AP2 = 'AA:BB:CC:DD:EE:FF';
    // AP1 主设备 40 帧
    for (let i = 0; i < 40; i++) {
      seq.push({ dt: 0.01, f: { dir: 'dl', sta: SPEAKER, ap: AP, srcIP: GW, dstIP: SPEAKER_IP, sport: RTP_PORT, dport: 6000, udp: true, payload: 172 } });
    }
    // AP2 邻区干扰 5 帧
    for (let i = 0; i < 5; i++) {
      seq.push({ dt: 0.01, f: { dir: 'dl', sta: MIC, ap: AP2, srcIP: GW, dstIP: MIC_IP, sport: RTP_PORT, dport: 6001, udp: true, payload: 172 } });
    }
    const mixed = assemble(seq);
    const s = analyzePcap(mixed, 'mixed.pcap', mixed.byteLength);
    const groups = detectTargetGroups(s.frames);
    expect(groups).toHaveLength(2);
    expect(groups[0].bssid).toBe(AP); // 帧量大的排前
    expect(groups[0].score).toBeGreaterThan(groups[1].score);
  });

  it('帧长离散的随机流量不被识别为周期流', () => {
    const seq: FSeq = [];
    const gaps = [0.003, 0.4, 0.012, 0.9, 0.055, 0.007, 1.2, 0.03, 0.8, 0.002, 0.6, 0.09, 0.015, 0.3, 0.044];
    gaps.forEach((g, i) => {
      seq.push({ dt: g, f: { dir: 'dl', sta: SPEAKER, ap: AP, srcIP: GW, dstIP: SPEAKER_IP, sport: 50000 + i, dport: 6000, udp: true, payload: 100 + i * 37 } });
    });
    const rnd = assemble(seq);
    const s = analyzePcap(rnd, 'random.pcap', rnd.byteLength);
    expect(detectStreamPatterns(s.frames)).toHaveLength(0);
  });
});
