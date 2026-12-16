// 传输层场景组：TCP 重传 / 零窗口（动态 chunk，按需增量下载）
import { assemble, STA1, AP, GW, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'tcp-retransmit': () => {
    const fr: FSeq = [];
    let seq = 5000;
    for (let i = 0; i < 60; i++) {
      const retrans = i % 7 === 0;
      if (!retrans) seq += 1460;
      fr.push({
        dt: 0.08,
        f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 51234,
          seq, ack: 9000, retry: retrans, payload: 1460 },
      });
      if (i % 7 === 5) {
        for (let k = 0; k < 4; k++) {
          fr.push({ dt: 0.01, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 51234, dport: 443, seq: 9000, ack: seq, tcpFlags: 0x10, payload: 0 } });
        }
      }
    }
    return assemble(fr);
  },
  'zero-window': () => {
    const fr: FSeq = [];
    for (let i = 0; i < 15; i++) {
      const up = i % 2 === 0;
      fr.push({ dt: 0.2, f: { dir: up ? 'ul' : 'dl', sta: STA1, ap: AP, srcIP: up ? '192.168.1.10' : GW, dstIP: up ? GW : '192.168.1.10', sport: 51000 + i, dport: 443 + (i % 4), payload: 80 + ((i * 53) % 300), seq: 1000 + i * 1460, ack: 2000 + i * 512 } });
    }
    for (let i = 0; i < 10; i++) {
      fr.push({ dt: 0.12, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 51234, dport: 443, seq: 8000, ack: 20000, tcpFlags: 0x10, window: 0 } });
      fr.push({ dt: 0.3, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 51234, seq: 20000, ack: 8000, tcpFlags: 0x10, window: 1200, payload: 1100 } });
    }
    return assemble(fr);
  },
};
