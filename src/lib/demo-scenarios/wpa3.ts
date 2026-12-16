// ============ WPA3 (SAE/OWE) 场景组：6GHz 强制 SAE 认证被拒 / OWE 过渡（动态 chunk，按需增量下载）============
import { assemble6, assocReqBody, assocRespBody, AP6, STA6A, STA6B, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

// Beacon body：固定头(8+2 capability)+SSID IE+Rates IE+DS IE+RSN IE(id48, CCMP, PMF cap/req)
const beaconBodyPmf = (ssid: string, channel: number, req: boolean): { dt: number; f: FSeq[number]['f'] } => ({
  dt: 0.15,
  f: {
    fc: 0x80, dir: 'dl' as const, sta: ssid === 'Lab-WPA3' ? STA6A : STA6B, ap: AP6,
    mgmtBody: [
      ...new Array(8).fill(0), 0x64, 0, 0x00, 0x21, 0, 0,
      0, ssid.length, ...[...ssid].map((c) => c.charCodeAt(0)),
      1, 8, 0x82, 0x84, 0x8c, 0x96, 0x24, 0x30, 0x48, 0x60,
      3, 1, channel,
      48, 6, 1, 0, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, req ? 0x00 : 0x80, req ? 0x01 : 0x00,
    ],
  },
});

// Authentication 帧（subtype 11）body = Algo(2)+Seq(2)+Status(2)，fc=0xb0
const authFrame = (sta: string, algo: number, seq: number, status: number) => ({
  dt: 0.25,
  f: { fc: 0xb0, dir: 'ul' as const, sta, ap: AP6, mgmtBody: [algo & 0xff, 0, seq & 0xff, 0, status & 0xff, (status >> 8) & 0xff] },
});

export const builders: ScenarioBuilders = {
  'wpa3-sae-reject': () => {
    const fr: FSeq = [];
    for (let i = 0; i < 6; i++) fr.push(beaconBodyPmf('Lab-WPA3', 37, true));
    // 终端反复以 SAE(algo=3) 认证，AP 回 status=1（unspecified failure，典型口令错误/anti-clogging）
    for (let r = 0; r < 5; r++) {
      fr.push(authFrame(STA6A, 3, 1, 0));
      fr.push({ dt: 0.03, f: { fc: 0xb0, dir: 'dl', sta: STA6A, ap: AP6, mgmtBody: [3, 0, 2, 0, 1, 0] } });
      fr.push({ dt: 0.4, f: { fc: 0x00, dir: 'ul', sta: STA6A, ap: AP6, mgmtBody: assocReqBody('Lab-WPA3') } });
      fr.push({ dt: 0.02, f: { fc: 0x10, dir: 'dl', sta: STA6A, ap: AP6, mgmtBody: assocRespBody(1) } });
    }
    // 第二台终端正常入网后跑流量作对照
    for (let i = 0; i < 8; i++) fr.push({ dt: 0.2, f: { dir: i % 2 ? 'ul' : 'dl', sta: STA6B, ap: AP6, srcIP: i % 2 ? '192.168.9.30' : '10.0.0.5', dstIP: i % 2 ? '10.0.0.5' : '192.168.9.30', sport: 58000 + i, dport: 443, payload: 150 } });
    return assemble6(fr, 37);
  },
  'owe-transition': () => {
    const fr: FSeq = [];
    // OWE(algo=4)：开放网络增强加密过渡，部分终端前两次认证被拒(status=12)后成功
    for (let r = 0; r < 4; r++) {
      fr.push(authFrame(STA6B, 4, 1, 0));
      fr.push({ dt: 0.03, f: { fc: 0xb0, dir: 'dl', sta: STA6B, ap: AP6, mgmtBody: [4, 0, 2, 0, r < 2 ? 12 : 0, 0] } });
    }
    for (let i = 0; i < 6; i++) fr.push(beaconBodyPmf('Guest-OWE', 93, false));
    for (let i = 0; i < 10; i++) fr.push({ dt: 0.12, f: { dir: i % 2 ? 'ul' : 'dl', sta: STA6A, ap: AP6, srcIP: i % 2 ? '192.168.9.40' : '10.0.0.5', dstIP: i % 2 ? '10.0.0.5' : '192.168.9.40', sport: 59000 + i, dport: 443, payload: 120 } });
    return assemble6(fr, 93);
  },
};
