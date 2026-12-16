// 传输层扩展场景组：RST 重置 / IP 分片 / 慢响应 / 流静默 / Keepalive / 挥手异常 / 乱序 / 无响应 / ICMP 不可达
import { assemble, STA1, AP, GW, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'tcp-rst-frag': () => {
    const fr: FSeq = [];
    // 正常三次握手 + 数据
    fr.push({ dt: 0.05, f: { dir: 'ul', sta: STA1, ap: AP, sport: 52000, dport: 8080, tcpFlags: 0x02, seq: 1000, ack: 0, payload: 0 } });
    fr.push({ dt: 0.05, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 8080, dport: 52000, tcpFlags: 0x12, seq: 5000, ack: 1001, payload: 0 } });
    fr.push({ dt: 0.02, f: { dir: 'ul', sta: STA1, ap: AP, sport: 52000, dport: 8080, tcpFlags: 0x10, seq: 1001, ack: 5001, payload: 0 } });
    // 服务端对未监听端口直接 RST
    for (let i = 0; i < 3; i++) {
      fr.push({ dt: 0.3, f: { dir: 'ul', sta: STA1, ap: AP, sport: 52100 + i, dport: 9999, tcpFlags: 0x02, seq: 2000 + i, ack: 0, payload: 0 } });
      fr.push({ dt: 0.03, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 9999, dport: 52100 + i, tcpFlags: 0x04, seq: 0, ack: 2001 + i, payload: 0 } });
    }
    // IP 分片：MF 置位的首片 + 后续片（flagsFrag bit13 → frag）
    fr.push({ dt: 0.1, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 52000, seq: 7000, ack: 9000, payload: 1400, ipFrag: 0x2000 } });
    fr.push({ dt: 0.01, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 52000, seq: 8400, ack: 9000, payload: 600, ipFrag: 175 } });
    return assemble(fr);
  },
  'slow-silent-flow': () => {
    const fr: FSeq = [];
    // 请求 → 260ms 后才回响应 → slow-resp
    fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA1, ap: AP, sport: 53000, dport: 80, seq: 1000, ack: 5000, payload: 120 } });
    fr.push({ dt: 0.26, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 53000, seq: 5000, ack: 1120, payload: 800 } });
    // 同连接 6s 静默后恢复 → timeout
    fr.push({ dt: 6.2, f: { dir: 'ul', sta: STA1, ap: AP, sport: 53000, dport: 80, seq: 1120, ack: 5800, payload: 60 } });
    fr.push({ dt: 0.05, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 53000, seq: 5800, ack: 1180, payload: 200 } });
    // Keepalive：空闲 50s 的纯 ACK（payloadLen=0 → lastAct 不刷新，idle 从上一活动帧起算）
    fr.push({ dt: 50, f: { dir: 'ul', sta: STA1, ap: AP, sport: 53000, dport: 80, seq: 1180, ack: 6000, tcpFlags: 0x10, payload: 0 } });
    // 四次挥手异常：同方向重复 FIN → fin-wait
    fr.push({ dt: 0.5, f: { dir: 'ul', sta: STA1, ap: AP, sport: 53000, dport: 80, seq: 1180, ack: 6000, tcpFlags: 0x11, payload: 0 } });
    fr.push({ dt: 1.0, f: { dir: 'ul', sta: STA1, ap: AP, sport: 53000, dport: 80, seq: 1180, ack: 6000, tcpFlags: 0x11, payload: 0 } });
    // 乱序：seq 跳号后再补中间段 → out-of-order
    fr.push({ dt: 0.1, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 53000, seq: 6000, ack: 1180, payload: 300 } });
    fr.push({ dt: 0.02, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 53000, seq: 7000, ack: 1180, payload: 1000 } });
    fr.push({ dt: 0.02, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 53000, seq: 6300, ack: 1180, payload: 500 } });
    return assemble(fr);
  },
  'arp-dns-loss': () => {
    const fr: FSeq = [];
    // ARP who-has 无回应 → no-response（ethertype 0x0806，Op=1）
    const arpReq = [
      0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0, 1,
      0xa4, 0x83, 0xe7, 0x2b, 0x1c, 0x9f, 192, 168, 1, 50,
      0, 0, 0, 0, 0, 0, 10, 0, 0, 5,
    ];
    fr.push({ dt: 0.1, f: { dir: 'ul', sta: STA1, ap: AP, ethertype: 0x0806, payload: new Uint8Array(arpReq) } });
    // DNS 查询 txid=0x3344 无回包，后续帧间隔 >1s → no-response
    fr.push({ dt: 0.2, f: { dir: 'ul', sta: STA1, ap: AP, udp: true, sport: 53500, dport: 53, dnsTxid: 0x3344, dnsName: 'dead.example.net' } });
    fr.push({ dt: 1.5, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 52000, seq: 9000, ack: 3000, payload: 300 } });
    // ICMP Destination Unreachable（proto 1, type 3）→ icmp-unreachable
    const icmp = new Uint8Array([3, 1, 0, 0, ...new Array(8).fill(0), ...new Array(28).fill(7)]);
    fr.push({ dt: 0.1, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', icmpPayload: icmp } });
    return assemble(fr);
  },
};
