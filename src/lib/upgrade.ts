// ============ P0-8 upgrade（模式 B → 模式 A）：后台握手侦察 + 就绪清单 + 一键升级 ============
// 定位：模式 B（仅观测）不是失败态，而是一等公民路径——先出结论，再后台侦察握手材料，
// 材料齐了给出一键 upgrade；升级后只对目标组重跑解密，不污染其他组的既有结论。
import type { PcapFrame, TargetGroup, HandshakeRecord } from '@/types/pcap';

/** 就绪清单单项 */
export interface ReadinessItem {
  key: 'handshake' | 'key' | 'encrypted' | 'bidirectional';
  label: string;
  ok: boolean;
  /** 缺失时的补齐建议 */
  hint: string;
}

export interface UpgradeReadiness {
  groupId: string;
  /** 是否可一键升级到模式 A */
  ready: boolean;
  items: ReadinessItem[];
  /** 阻塞原因（ready=false 时非空） */
  blockers: string[];
}

/**
 * 计算某目标组的升级就绪清单。
 * @param group 目标组
 * @param frames 全量帧（用于统计加密帧与双向性）
 * @param handshakes 已提取的握手
 * @param hasKey 是否已装入口令/PMK
 */
export function checkUpgradeReadiness(
  group: TargetGroup,
  frames: PcapFrame[],
  handshakes: HandshakeRecord[],
  hasKey: boolean,
): UpgradeReadiness {
  const groupFrames = frames.filter((f) => f.apMac === group.bssid);
  const encrypted = groupFrames.filter((f) => f.encrypted).length;
  const hs = handshakes.filter((h) => h.apMac === group.bssid);
  const complete = hs.filter((h) => h.complete).length;
  const bidirectional = group.stas.some((s) => s.upFrames > 0 && s.downFrames > 0);

  const items: ReadinessItem[] = [
    {
      key: 'handshake',
      label: `完整四次握手（${complete}/${hs.length}）`,
      ok: complete > 0,
      hint: '抓包需覆盖 STA 关联/重连过程；可导入额外 EAPOL pcap 补齐',
    },
    {
      key: 'key',
      label: '已装入口令或 PMK',
      ok: hasKey,
      hint: '在密钥面板输入该 SSID 的口令，或粘贴 64 位 PMK',
    },
    {
      key: 'encrypted',
      label: `存在加密数据帧（${encrypted}）`,
      ok: encrypted > 0,
      hint: '该组无加密帧，无需解密即可直接分析明文',
    },
    {
      key: 'bidirectional',
      label: '上下行双向可见',
      ok: bidirectional,
      hint: '仅单向可见时节奏判定置信度受限，建议补抓对向流量',
    },
  ];

  const blockers = items.filter((i) => !i.ok && i.key !== 'bidirectional').map((i) => i.hint);
  return { groupId: group.id, ready: blockers.length === 0, items, blockers };
}

/** 后台握手侦察：从帧集合中筛出目标组相关的 EAPOL 帧（供 UI 提示「正在侦察」） */
export function scoutHandshakeFrames(group: TargetGroup, frames: PcapFrame[]): PcapFrame[] {
  return frames.filter((f) => f.eapol && f.apMac === group.bssid);
}

/** 升级后隔离：只保留目标组的解密结论，其他组标记为未升级（避免误以为全局已解密） */
export function isolateAfterUpgrade(groups: TargetGroup[], upgradedId: string): TargetGroup[] {
  return groups.map((g) =>
    g.id === upgradedId
      ? { ...g, mode: 'A' as const, reasons: [...g.reasons, '已通过 upgrade 升级为可解密模式'] }
      : g,
  );
}
