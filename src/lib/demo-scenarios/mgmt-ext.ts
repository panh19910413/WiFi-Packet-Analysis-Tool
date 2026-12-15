// 空口/管理帧扩展场景组：bad-fcs / unknown-mgmt / amsdu-anomaly / ps-poll-timeout / radius-reject / gtk-rekey-fail
import { assemble, assemble6, normalTraffic, STA1, AP, GW, type ScenarioBuilders, type FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'rf-mgmt-ext': () => {
    const fr: FSeq = [];
    // A-MSDU 超长聚合异常（order 位 → QoS 26B 头 + payload >2304B）→ amsdu-anomaly
    fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA1, ap: AP, order: true, sport: 55000, dport: 443, seq: 9000, ack: 4000, payload: 2400 } });
    fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA1, ap: AP, order: true, sport: 55001, dport: 443, seq: 11400, ack: 4000, payload: 2500 } });
    // RADIUS Access-Reject（UDP 1812，Code=3）→ radius-reject
    const rad = new Uint8Array(20 + 16);
    rad[0] = 3; rad[1] = 7; rad[2] = 0; rad[3] = 36; // Code=Access-Reject Identifier Length
    fr.push({ dt: 0.2, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: '10.0.0.9', dstIP: GW, udp: true, sport: 1812, dport: 45000, payload: rad } });
    fr.push(...normalTraffic(6, 443));
    return assemble(fr);
  },
  'ps-poll-stall': () => {
    const fr: FSeq = [];
    fr.push(...normalTraffic(4, 443));
    // PS-Poll（type0/subtype6 → fc = 6<<4 | 0<<2 = 0x60；0xa4 实为 ACK）后 1s 内无下行响应 → ps-poll-timeout
    fr.push({ dt: 0.5, f: { fc: 0x60, dir: 'ul', sta: STA1, ap: AP } });
    fr.push({ dt: 2.0, f: { fc: 0x60, dir: 'ul', sta: STA1, ap: AP } });
    // 未知管理子类型 subtype 7 → fc = 7<<4 | 0<<2 = 0x70 → unknown-mgmt
    // 注意：parser 中 subtype 13 也映射 Action，但 13 已在已知列表内；7 不在 [0,1,2,3,4,5,8,11,12,13,14] → unknown-mgmt
    fr.push({ dt: 0.3, f: { fc: 0x70, dir: 'dl', sta: STA1, ap: AP, mgmtBody: [1, 2, 3, 4] } });
    // 末尾刻意不再产生任何 dl 数据帧（normalTraffic 会引入 dl 响应导致超时判定失效），
    // 第二张 PS-Poll 之后仅有 unknown-mgmt（dir unknown，非 dl）→ 保证 ps-poll-timeout 命中
    return assemble(fr);
  },
  'bad-fcs-gtk': () => {
    const fr: FSeq = [];
    fr.push(...normalTraffic(8, 443));
    // GTK rekey：目的 01:00:5E 组播的 EAPOL 帧后 >5s 才有下行 → gtk-rekey-fail
    fr.push({ dt: 0.2, f: { dir: 'dl', sta: '01:00:5E:7F:00:FB', ap: AP, eapolMsg: 3, eapolAnonce: ANONCE, eapolSnonce: SNONCE, eapolMic: MIC_FAKE } });
    fr.push({ dt: 6.0, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 51234, seq: 30000, ack: 9000, payload: 200 } });
    // assemble6（linktype 127 + radiotap flags bit2 = FailFCS）→ parser case 1 置 fcsError → bad-fcs
    console.log('[mgmt-ext] bad-fcs-gtk frames =', fr.length, '(assemble6 fcsBad=true)');
    return assemble6(fr, 36, -55, true);
  },
};

const ANONCE = 'A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90';
const SNONCE = '0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0';
const MIC_FAKE = 'DEADBEEFCAFE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123';
