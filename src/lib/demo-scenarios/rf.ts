// 空口质量场景组：弱信号 / Beacon 扫描全景（动态 chunk，按需增量下载）
import { assemble, normalTraffic, beaconBody, STA1, STA2, AP, GW, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'weak-signal': () => {
    const fr: FSeq = [];
    for (let i = 0; i < 70; i++) {
      fr.push({ dt: 0.1, f: { dir: i % 2 ? 'ul' : 'dl', sta: STA2, ap: AP, srcIP: i % 2 ? '192.168.1.52' : GW, dstIP: i % 2 ? GW : '192.168.1.52', sport: 54000 + i, dport: 443, retry: i % 3 === 0, payload: 200 + (i % 5) * 60 } });
    }
    return assemble(fr);
  },
  'beacon-probe': () => {
    const fr: FSeq = [];
    const ssids: Array<[string, number]> = [['Office-5G', 36], ['Guest-2.4G', 6], ['IOT-NET', 149]];
    for (let i = 0; i < 30; i++) {
      const [s, ch] = ssids[i % 3];
      fr.push({ dt: 0.1, f: { fc: 0x80, dir: 'dl', sta: STA1, ap: `9C:2F:71:0${i % 3}:5D:0${ch % 9}`, mgmtBody: beaconBody(s, ch) } });
      if (i % 5 === 0) fr.push({ dt: 0.05, f: { fc: 0x40, dir: 'ul', sta: STA1, ap: 'ff:ff:ff:ff:ff:ff', mgmtBody: [4, 0, ...[...s].map((c) => c.charCodeAt(0))] } });
    }
    fr.push(...normalTraffic(20, 443));
    return assemble(fr);
  },
};
