// 空口质量 + 邻区竞争场景组（动态 chunk，按需增量下载）
import { assemble, normalTraffic, beaconBody, assembleRadiotap, STA1, STA2, AP, GW, type ScenarioBuilders, type FSeqAt } from '../demo-synth';
import type { FSeq } from '../demo-synth';

/** 邻区 AP：与主 AP 同处 36 信道（5180MHz），真实办公/演出现场最常见的干扰来源 */
const NEI_AP = '9C:2F:71:B8:44:36';
const NEI_STA = '6C:4B:90:1D:22:7E';
/** 对照 AP：44 信道（5220MHz），20MHz 带宽与 36 信道不重叠，不应被算成邻区 */
const FAR_AP = '9C:2F:71:C1:77:44';
const FAR_STA = '6C:4B:90:1D:22:7F';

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
  // 多 STA-单 AP 音频房间被隔壁 AP 分走空口的典型工况：
  // 只看本 AP 利用率会觉得「还有余量」，把邻区占用加起来才知道介质早就排满了。
  'co-channel-interference': () => {
    const fr: FSeqAt[] = [];
    for (let i = 0; i < 70; i++) {
      // 主 AP：两台音频终端 20ms 周期的 UDP 小包（160B 载荷 ≈ Opus 32kbps@20ms）
      fr.push({
        dt: 0.04,
        f: {
          dir: i % 2 ? 'ul' : 'dl', sta: i % 2 ? STA1 : STA2, ap: AP, udp: true, dport: 5004,
          srcIP: i % 2 ? '192.168.1.51' : GW, dstIP: i % 2 ? GW : '192.168.1.51',
          sport: 5004, payload: 160, retry: i % 11 === 0,
        },
      });
      // 邻区 AP：同信道大流量下行，抢占介质
      fr.push({
        dt: 0.01, freq: 5180, sig: -44,
        f: { dir: 'dl', sta: NEI_STA, ap: NEI_AP, dstIP: '192.168.2.30', srcIP: GW, sport: 443, dport: 51000 + i, payload: 700 },
      });
      // 对照 AP：44 信道，仅少量帧，验证「不同信道不进邻区列表」
      if (i % 4 === 0) {
        fr.push({
          dt: 0.005, freq: 5220, sig: -67,
          f: { dir: 'dl', sta: FAR_STA, ap: FAR_AP, dstIP: '192.168.3.11', srcIP: GW, sport: 80, dport: 52000 + i, payload: 120 },
        });
      }
    }
    return assembleRadiotap(fr, { freq: 5180, width: 20, sig: -52 });
  },
};
