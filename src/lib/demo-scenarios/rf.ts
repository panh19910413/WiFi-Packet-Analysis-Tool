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
  // 只看本 AP 利用率会觉得「还有余量」，把邻区占用加起来才知道介质早已被分走一大块。
  //
  // 数值必须按真实 PHY 速率给：邻区那台终端在会议室隔墙后面，RSSI 只有 -74dBm，
  // 只能协商到 MCS0/20MHz(6.5Mbps)——1500B 大包单帧就吃掉约 1.97ms 空口。
  // 每 20ms 周期发 2 帧 ≈ 3.9ms，占周期约三成；若沿用帧长启发式（1500B 填 144Mbps），
  // 邻区占用会被算成 0.x%，「邻区抢走空口」这个结论永远不会出现（阈值 12%）。
  'co-channel-interference': () => {
    const fr: FSeqAt[] = [];
    for (let i = 0; i < 100; i++) {
      // 主 AP：两台音频终端 20ms 周期交替发 160B 小包（Opus 32kbps@20ms）
      fr.push({
        dt: 0.008,
        f: {
          dir: i % 2 ? 'ul' : 'dl', sta: i % 2 ? STA1 : STA2, ap: AP, udp: true, dport: 5004,
          srcIP: i % 2 ? '192.168.1.51' : GW, dstIP: i % 2 ? GW : '192.168.1.51',
          sport: 5004, payload: 160, retry: i % 11 === 0,
        },
      });
      // 邻区 AP：同信道下行视频流，远距离低速率，每周期 2 个 1500B 大包
      for (let j = 0; j < 2; j++) {
        fr.push({
          dt: 0.002, freq: 5180, sig: -74, rateMbps: 6.5,
          f: {
            dir: 'dl', sta: NEI_STA, ap: NEI_AP, dstIP: '192.168.2.30', srcIP: GW,
            sport: 443, dport: 51000 + i * 2 + j, payload: 1500,
          },
        });
      }
      // 对照 AP：44 信道，仅少量帧，验证「不同信道不进邻区列表」
      if (i % 4 === 0) {
        fr.push({
          dt: 0.005, freq: 5220, sig: -67,
          f: { dir: 'dl', sta: FAR_STA, ap: FAR_AP, dstIP: '192.168.3.11', srcIP: GW, sport: 80, dport: 52000 + i, payload: 120 },
        });
      }
    }
    if (import.meta.env.DEV) {
      console.log(
        `[demo:co-channel-interference] 帧=${fr.length} 周期=100 邻区=2×1500B@6.5Mbps/周期（约 3.9ms 空口）`,
      );
    }
    return assembleRadiotap(fr, { freq: 5180, width: 20, sig: -52 });
  },
};
