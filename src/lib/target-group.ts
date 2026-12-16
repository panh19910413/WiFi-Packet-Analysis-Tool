// ============ P0-1 目标组定位：SSID → BSSID → STA 清单 + 候选打分 + 握手匹配摘要 ============
// 定位：排障第一步是「锁定要分析的目标组」。抓包里常有多个 BSSID/SSID 混杂，
// 这里不做预检拦截，而是给出全部候选组并打分，允许人工兜底指定。
import type { PcapFrame, TargetGroup, HandshakeRecord } from '@/types/pcap';

/** 从帧集合提取 SSID → BSSID 映射（Beacon/ProbeResp 的 ssid 字段已在解析期填充） */
export function buildSsidMap(frames: PcapFrame[]): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  for (const f of frames) {
    if (!f.ssid || !f.apMac) continue;
    if (!map.has(f.ssid)) map.set(f.ssid, new Set());
    map.get(f.ssid)!.add(f.apMac);
  }
  return map;
}

/** 主入口：按 BSSID 聚合出目标组候选，按置信度降序 */
export function detectTargetGroups(frames: PcapFrame[], handshakes: HandshakeRecord[] = []): TargetGroup[] {
  // bssid → { ssid, sta → 计数 }
  const byBssid = new Map<string, {
    ssid?: string;
    stas: Map<string, { frames: number; up: number; down: number }>;
  }>();

  for (const f of frames) {
    if (!f.apMac) continue;
    let g = byBssid.get(f.apMac);
    if (!g) { g = { stas: new Map() }; byBssid.set(f.apMac, g); }
    if (f.ssid) g.ssid = f.ssid;
    if (!f.staMac) continue;
    let s = g.stas.get(f.staMac);
    if (!s) { s = { frames: 0, up: 0, down: 0 }; g.stas.set(f.staMac, s); }
    s.frames++;
    if (f.dir === 'ul') s.up++;
    else if (f.dir === 'dl') s.down++;
  }

  const hsByBssid = new Map<string, HandshakeRecord[]>();
  for (const h of handshakes) {
    if (!hsByBssid.has(h.apMac)) hsByBssid.set(h.apMac, []);
    hsByBssid.get(h.apMac)!.push(h);
  }

  const groups: TargetGroup[] = [];
  for (const [bssid, g] of byBssid) {
    const stas = [...g.stas.entries()]
      .map(([mac, c]) => ({ mac, frames: c.frames, upFrames: c.up, downFrames: c.down }))
      .sort((a, b) => b.frames - a.frames);
    if (!stas.length) continue; // 只有 Beacon 无数据帧的 BSSID 不构成目标组

    const hs = hsByBssid.get(bssid) ?? [];
    const complete = hs.filter((h) => h.complete).length;
    const totalFrames = stas.reduce((n, s) => n + s.frames, 0);
    const bidirectional = stas.some((s) => s.upFrames > 0 && s.downFrames > 0);

    // 打分：帧量(40) + 双向性(20) + 握手完整度(30) + SSID 已知(10)
    const reasons: string[] = [];
    let score = 0;
    const frameScore = Math.min(40, Math.round((totalFrames / 200) * 40));
    score += frameScore;
    if (totalFrames >= 50) reasons.push(`帧量充足（${totalFrames} 帧）`);
    if (bidirectional) { score += 20; reasons.push('上下行双向可见'); }
    else reasons.push('仅单向可见，节奏判定置信度受限');
    if (complete > 0) { score += 30; reasons.push(`完整握手 ${complete} 组，可解密`); }
    else if (hs.length > 0) { score += 10; reasons.push(`握手不完整（${hs.length} 组），仅可观测`); }
    else reasons.push('未捕获握手，仅可观测');
    if (g.ssid) { score += 10; reasons.push(`SSID 已知：${g.ssid}`); }
    else reasons.push('SSID 未知（无 Beacon/ProbeResp）');

    groups.push({
      id: `tg_${bssid.replace(/:/g, '')}`,
      ssid: g.ssid,
      bssid,
      stas,
      score: Math.min(100, score),
      reasons,
      handshake: { total: hs.length, complete, pmkid: hs.find((h) => h.pmkid)?.pmkid },
      mode: complete > 0 ? 'A' : 'B',
    });
  }

  return groups.sort((a, b) => b.score - a.score);
}

/** 人工兜底：把指定 BSSID 标记为 manual 并置顶 */
export function pinTargetGroup(groups: TargetGroup[], bssid: string): TargetGroup[] {
  return groups
    .map((g) => (g.bssid === bssid ? { ...g, manual: true, score: 100 } : { ...g, manual: false }))
    .sort((a, b) => Number(!!b.manual) - Number(!!a.manual) || b.score - a.score);
}

/** 组与握手匹配摘要（供 UI 一行展示） */
export function groupSummary(g: TargetGroup): string {
  const hs = g.handshake.complete > 0
    ? `握手 ${g.handshake.complete}/${g.handshake.total} 完整`
    : g.handshake.total > 0 ? `握手 ${g.handshake.total} 组不完整` : '无握手';
  return `${g.ssid ?? '未知 SSID'} · ${g.stas.length} STA · ${hs} · 模式 ${g.mode}`;
}
