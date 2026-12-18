// ============ AP 网络总览：多 STA 场景下按 AP 聚合的全局视角 ============
// 定位：抓包里常有多台 AP、每台 AP 下挂多个 STA。目标组面板只回答「哪个 BSSID 值得分析」，
// 但排障还需要先看清「整个网络里有几台 AP、每台挂了多少 STA、谁在拖后腿」。
// 本模块把 flows / anomalies / utilization 三份结果按 AP 归并成一张总览表。
import type { StaApFlow, AnomalyPoint, ApUtilization } from '@/types/pcap';

export interface ApOverview {
  apMac: string;
  ssid?: string;
  /** 该 AP 下的 STA 数 */
  staCount: number;
  /** 该 AP 下的 STA MAC 列表（与 staCount 同源，供全网去重统计） */
  staMacs: string[];
  /** 该 AP 下的流条数（STA↔AP 组合数） */
  flowCount: number;
  /** 帧总数 */
  frames: number;
  /** 字节总数 */
  bytes: number;
  /** 异常点总数 */
  anomalyCount: number;
  /** 严重级异常数 */
  criticalCount: number;
  /** 加权健康分（按帧量加权，0-100） */
  healthScore: number;
  /** 最差流的健康分，用于快速定位拖后腿的 STA */
  worstFlowScore: number;
  /** 最差流对应的 STA */
  worstStaMac?: string;
  /** 空口占用率 %（来自 utilization，可能缺失） */
  airtimeUtilPct?: number;
  /** 公平性指数（来自 utilization，可能缺失） */
  fairnessIndex?: number;
  /** 主导信道 */
  channel?: number;
  /** 主导频段 */
  band?: '2.4G' | '5G' | '6G';
  /** 负载评级 */
  grade?: ApUtilization['grade'];
}

/** 按 AP 归并 flows / anomalies / utilization，输出按异常数降序的总览 */
export function buildApOverview(
  flows: StaApFlow[],
  anomalies: AnomalyPoint[],
  utilization: ApUtilization[],
): ApOverview[] {
  const map = new Map<string, ApOverview>();
  const ensure = (apMac: string): ApOverview => {
    let a = map.get(apMac);
    if (!a) {
      a = {
        apMac,
        staCount: 0,
        staMacs: [],
        flowCount: 0,
        frames: 0,
        bytes: 0,
        anomalyCount: 0,
        criticalCount: 0,
        healthScore: 100,
        worstFlowScore: 100,
      };
      map.set(apMac, a);
    }
    return a;
  };

  // 1) 流维度：STA 去重、帧量/字节累加、健康分按帧量加权
  const staSets = new Map<string, Set<string>>();
  const weighted = new Map<string, { sum: number; weight: number }>();
  for (const f of flows) {
    const a = ensure(f.apMac);
    if (!a.ssid && f.ssid) a.ssid = f.ssid;
    a.flowCount++;
    a.frames += f.frames.length;
    a.bytes += f.bytesUp + f.bytesDown;
    if (!staSets.has(f.apMac)) staSets.set(f.apMac, new Set());
    staSets.get(f.apMac)!.add(f.staMac);
    const w = weighted.get(f.apMac) ?? { sum: 0, weight: 0 };
    const weight = Math.max(1, f.frames.length);
    w.sum += f.healthScore * weight;
    w.weight += weight;
    weighted.set(f.apMac, w);
    if (f.healthScore < a.worstFlowScore) {
      a.worstFlowScore = f.healthScore;
      a.worstStaMac = f.staMac;
    }
  }
  for (const [ap, set] of staSets) {
    const a = map.get(ap);
    if (a) {
      a.staCount = set.size;
      a.staMacs = [...set];
    }
  }
  for (const [ap, w] of weighted) {
    const a = map.get(ap);
    if (a && w.weight > 0) a.healthScore = Math.round(w.sum / w.weight);
  }

  // 2) 异常维度：按 flowId 反查所属 AP
  const flowAp = new Map<string, string>();
  for (const f of flows) flowAp.set(f.id, f.apMac);
  for (const an of anomalies) {
    const ap = flowAp.get(an.flowId);
    if (!ap) continue;
    const a = ensure(ap);
    a.anomalyCount++;
    if (an.severity === 'critical') a.criticalCount++;
  }

  // 3) 利用率维度：空口占用、公平性、信道、评级
  // 只补充已有 AP 的画像，不因 utilization 单独建行：utilization 会把只发 Beacon 的 AP 也纳入，
  // 这类 AP 没有数据流，若单独成行会显示「0 STA 0 帧 占用 100%」的误导性条目。
  for (const u of utilization) {
    const a = map.get(u.apMac);
    if (!a) continue;
    if (!a.ssid && u.ssid) a.ssid = u.ssid;
    a.airtimeUtilPct = u.airtimeUtilPct;
    a.fairnessIndex = u.fairnessIndex;
    a.channel = u.channel;
    a.band = u.band;
    a.grade = u.grade;
  }

  const list = [...map.values()].sort(
    (x, y) => y.anomalyCount - x.anomalyCount || y.frames - x.frames,
  );
  console.info(
    '[ap-overview] 聚合完成',
    list.map((a) => `${a.ssid || '?'}@${a.apMac} sta=${a.staCount} frames=${a.frames} 异常=${a.anomalyCount}`),
  );
  return list;
}

/** 总览汇总行：全网 AP 数 / STA 数 / 异常数 */
export function overviewTotals(list: ApOverview[]) {
  return {
    apCount: list.length,
    // 同一 STA 漫游到多台 AP 时会在每台 AP 下各计一次，全网合计必须按 MAC 去重，
    // 否则标题行「X AP · Y STA」的 STA 总数会虚高
    staCount: new Set(list.flatMap((a) => a.staMacs)).size,
    anomalyCount: list.reduce((n, a) => n + a.anomalyCount, 0),
    criticalCount: list.reduce((n, a) => n + a.criticalCount, 0),
  };
}
