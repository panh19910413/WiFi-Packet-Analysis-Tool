// 空口管理帧场景组：Deauth 风暴 / 关联拒绝（动态 chunk，按需增量下载）
import { assemble, normalTraffic, deauthBody, assocReqBody, assocRespBody, STA1, STA2, AP, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'deauth-flood': () => {
    const fr: FSeq = [...normalTraffic(40, 443)];
    for (let i = 0; i < 12; i++) {
      fr.push({ dt: 0.05, f: { fc: 0xc0, dir: 'dl', sta: i % 2 ? STA1 : STA2, ap: AP, mgmtBody: deauthBody(i % 2 ? 2 : 7) } });
    }
    fr.push(...normalTraffic(30, 443));
    return assemble(fr);
  },
  'assoc-reject': () => {
    const fr: FSeq = [...normalTraffic(20, 443)];
    for (let r = 0; r < 4; r++) {
      fr.push({ dt: 0.3, f: { fc: 0xb0, dir: 'ul', sta: STA1, ap: AP, mgmtBody: [0, 0, 0, 0, 0, 0] } });
      fr.push({ dt: 0.02, f: { fc: 0xb0, dir: 'dl', sta: STA1, ap: AP, mgmtBody: [0, 0, 0, 0, 12, 0] } });
      fr.push({ dt: 0.15, f: { fc: 0x00, dir: 'ul', sta: STA1, ap: AP, mgmtBody: assocReqBody('Office-5G') } });
      fr.push({ dt: 0.02, f: { fc: 0x10, dir: 'dl', sta: STA1, ap: AP, mgmtBody: assocRespBody(r < 2 ? 12 : 17) } });
    }
    fr.push(...normalTraffic(20, 443));
    return assemble(fr);
  },
};
