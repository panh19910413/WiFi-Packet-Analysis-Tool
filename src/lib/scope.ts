// ============ 当前分析范围（全会话 / 某个 AP / 单条流）的唯一口径 ============
// 右栏概览、中栏异常表、批量导出条此前各写一份过滤，漂移后就出现同屏矛盾：
// 中栏按 AP 显示 4223 个异常点，右栏却写整个会话的 5000。
// 三处一律走 resolveScope，禁止再各自拼 activeGroupId / selectedFlowId 的过滤。
import type { AnomalyPoint, StaApFlow, TargetGroup } from '@/types/pcap';

export interface AnalysisScope {
  /** activeGroupId 对应的目标组；会话恢复后 targetGroups 可能为空，此时 group 为 null 但范围仍然生效 */
  group: TargetGroup | null;
  /** 选中的单条流；不属于当前 AP 时按未选中处理，避免「范围外残留」 */
  flow: StaApFlow | null;
  flows: StaApFlow[];
  anomalies: AnomalyPoint[];
  /** 范围内帧数：按流求和；全会话时用调用方传入的会话总帧数 */
  frames: number;
  /** 是否比全会话更窄（AP 或单流），界面据此标注范围语义 */
  narrowed: boolean;
  /** 可直接展示的范围描述 */
  label: string;
}

/**
 * 收敛当前范围。
 * activeGroupId 形如 `tg_<bssid 去冒号>`，与 AnomalyTable / FlowList 的既有口径一致：
 * 按 bssid 匹配流的 apMac（不依赖 targetGroups，恢复会话时它是空的）。
 */
export function resolveScope(
  flows: StaApFlow[],
  anomalies: AnomalyPoint[],
  targetGroups: TargetGroup[],
  activeGroupId: string | null,
  selectedFlowId: string | null,
  totalFrames?: number,
): AnalysisScope {
  const bssid = activeGroupId ? activeGroupId.replace(/^tg_/, '') : null;
  const groupFlows = bssid ? flows.filter((f) => f.apMac.replace(/:/g, '') === bssid) : flows;
  const picked = selectedFlowId ? groupFlows.find((f) => f.id === selectedFlowId) ?? null : null;
  const scopedFlows = picked ? [picked] : groupFlows;
  const flowIds = new Set(scopedFlows.map((f) => f.id));
  const scopedAnomalies = anomalies.filter((a) => flowIds.has(a.flowId));
  const group = activeGroupId ? targetGroups.find((g) => g.id === activeGroupId) ?? null : null;

  const narrowed = !!bssid || !!picked;
  const frames = narrowed
    ? scopedFlows.reduce((n, f) => n + f.frames.length, 0)
    : totalFrames ?? scopedFlows.reduce((n, f) => n + f.frames.length, 0);

  // activeGroupId 里的 bssid 去过冒号，展示时要还原成 MAC 形式，否则用户无法与列表里的地址对照
  const bssidText = scopedFlows[0]?.apMac ?? bssid?.replace(/(.{2})(?=.)/g, '$1:') ?? '';
  const label = picked
    ? `${picked.ssid ? `${picked.ssid} · ` : ''}${picked.staMac} → ${picked.apMac}`
    : bssid
      ? `${group?.ssid || '未知 SSID'} · ${bssidText} · ${scopedFlows.length} 条流`
      : `全部 ${flows.length} 条 STA-AP 流`;

  return { group, flow: picked, flows: scopedFlows, anomalies: scopedAnomalies, frames, narrowed, label };
}
