// 6GHz (WiFi 6E/7) 场景组：Deauth / MLO 窗口停滞 / 关联拒绝（动态 chunk，按需增量下载）
import { assemble6, beaconBody, deauthBody, assocReqBody, assocRespBody, AP6, STA6A, STA6B, GW, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'wifi6e-6g-deauth': () => {
    const fr: FSeq = [];
    for (let i = 0; i < 8; i++) fr.push({ dt: 0.1, f: { fc: 0x80, dir: 'dl', sta: STA6A, ap: AP6, mgmtBody: beaconBody('Lab-6E', 37) } });
    for (let i = 0; i < 14; i++) {
      fr.push({ dt: 0.15, f: { dir: i % 2 ? 'ul' : 'dl', sta: i % 3 ? STA6A : STA6B, ap: AP6, srcIP: i % 2 ? '192.168.9.20' : GW, dstIP: i % 2 ? GW : '192.168.9.20', sport: 56000 + i, dport: 443, payload: 120 + (i % 4) * 80 } });
    }
    for (let i = 0; i < 10; i++) fr.push({ dt: 0.04, f: { fc: 0xc0, dir: 'dl', sta: i % 2 ? STA6A : STA6B, ap: AP6, mgmtBody: deauthBody(i % 2 ? 2 : 7) } });
    for (let i = 0; i < 10; i++) fr.push({ dt: 0.12, f: { dir: 'ul', sta: STA6A, ap: AP6, srcIP: '192.168.9.20', dstIP: GW, sport: 56100 + i, dport: 443, payload: 100 } });
    return assemble6(fr, 37);
  },
  'wifi7-6g-mlo-stall': () => {
    const fr: FSeq = [];
    let seq = 9000;
    for (let i = 0; i < 50; i++) {
      const retrans = i % 4 === 0;
      if (!retrans) seq += 1460;
      fr.push({ dt: 0.06, f: { dir: 'dl', sta: STA6A, ap: AP6, srcIP: GW, dstIP: '192.168.9.20', sport: 443, dport: 57100, seq, ack: 15000, retry: retrans, payload: 1400 } });
      if (i % 6 === 5) fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA6A, ap: AP6, srcIP: '192.168.9.20', dstIP: GW, sport: 57100, dport: 443, seq: 15000, ack: seq, tcpFlags: 0x10, window: 0 } });
    }
    return assemble6(fr, 93);
  },
  'wifi6e-6g-assoc-reject': () => {
    const fr: FSeq = [];
    for (let r = 0; r < 5; r++) {
      fr.push({ dt: 0.3, f: { fc: 0xb0, dir: 'ul', sta: STA6B, ap: AP6, mgmtBody: [0, 0, 0, 0, 0, 0] } });
      fr.push({ dt: 0.02, f: { fc: 0xb0, dir: 'dl', sta: STA6B, ap: AP6, mgmtBody: [0, 0, 0, 0, 0, 0] } });
      fr.push({ dt: 0.15, f: { fc: 0x00, dir: 'ul', sta: STA6B, ap: AP6, mgmtBody: assocReqBody('Lab-6E') } });
      fr.push({ dt: 0.02, f: { fc: 0x10, dir: 'dl', sta: STA6B, ap: AP6, mgmtBody: assocRespBody(r < 3 ? 12 : 17) } });
    }
    for (let i = 0; i < 6; i++) fr.push({ dt: 0.2, f: { fc: 0x80, dir: 'dl', sta: STA6A, ap: AP6, mgmtBody: beaconBody('Lab-6E', 37) } });
    return assemble6(fr, 37);
  },
};
