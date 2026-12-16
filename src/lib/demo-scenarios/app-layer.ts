// 应用层场景组：DNS/HTTP/TLS/DHCP（动态 chunk，按需增量下载）
import { assemble, normalTraffic, dnsQuery, dnsResponse, dhcpDiscover, dhcpNak, httpReq, httpResp, tlsClientHello, STA1, STA2, AP, GW, type ScenarioBuilders } from '../demo-synth';
import type { FSeq } from '../demo-synth';

export const builders: ScenarioBuilders = {
  'dns-fail': () => {
    const fr: FSeq = [];
    for (let i = 0; i < 14; i++) {
      const name = i % 3 === 0 ? 'cdn-update.example-sinkhole.cn' : 'api.vendor-app.cn';
      fr.push({ dt: 0.25, f: { dir: 'ul', sta: i % 2 ? STA1 : STA2, ap: AP, srcIP: '192.168.1.50', dstIP: '223.5.5.5', sport: 40000 + i, dport: 53, udp: true, payload: dnsQuery(name, 0x1a2b + i) } });
      if (i % 4 !== 2) {
        fr.push({ dt: 0.03, f: { dir: 'dl', sta: i % 2 ? STA1 : STA2, ap: AP, srcIP: '223.5.5.5', dstIP: '192.168.1.50', sport: 53, dport: 40000 + i, udp: true, payload: dnsResponse(name, '93.184.216.34', 0x1a2b + i) } });
      }
    }
    fr.push(...normalTraffic(15, 443));
    return assemble(fr);
  },
  'http-error': () => {
    const fr: FSeq = [];
    for (let i = 0; i < 12; i++) {
      fr.push({ dt: 0.2, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 52000 + i, dport: 80, payload: httpReq('/v1/status', 'portal.local') } });
      fr.push({ dt: 0.05, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 80, dport: 52000 + i, payload: httpResp(i % 3 === 0 ? 200 : i % 3 === 1 ? 502 : 503, i % 3 === 0 ? 'OK' : i % 3 === 1 ? 'Bad Gateway' : 'Service Unavailable') } });
    }
    return assemble(fr);
  },
  'tls-fail': () => {
    const fr: FSeq = [];
    const alert = new Uint8Array([21, 3, 3, 0, 2, 2, 40]);
    for (let i = 0; i < 6; i++) {
      fr.push({ dt: 0.4, f: { dir: 'ul', sta: STA1, ap: AP, srcIP: '192.168.1.50', dstIP: GW, sport: 53000 + i, dport: 443, payload: tlsClientHello('update.device-vendor.cn') } });
      fr.push({ dt: 0.06, f: { dir: 'dl', sta: STA1, ap: AP, srcIP: GW, dstIP: '192.168.1.50', sport: 443, dport: 53000 + i, payload: alert } });
    }
    fr.push(...normalTraffic(15, 443));
    return assemble(fr);
  },
  'dhcp-nak': () => {
    const fr: FSeq = [...normalTraffic(10, 443)];
    for (let i = 0; i < 4; i++) {
      fr.push({ dt: 0.5, f: { dir: 'ul', sta: STA2, ap: AP, srcIP: '0.0.0.0', dstIP: '255.255.255.255', sport: 68, dport: 67, udp: true, payload: dhcpDiscover() } });
      fr.push({ dt: 0.04, f: { dir: 'dl', sta: STA2, ap: AP, srcIP: '192.168.1.1', dstIP: '255.255.255.255', sport: 67, dport: 68, udp: true, payload: dhcpNak() } });
    }
    return assemble(fr);
  },
};
