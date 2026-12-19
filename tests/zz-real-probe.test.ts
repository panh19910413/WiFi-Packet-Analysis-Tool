// 临时探针：用真实抓包跑解析/诊断/解密链路（数据文件不在仓库内，缺失时自动跳过）
import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { analyzePcap } from '../src/lib/pcap-parser';
import { extractHandshakes, makeFrameReader, eapolFrameOf } from '../src/lib/eapol-extract';
import { analyzeApUtilization } from '../src/lib/ap-utilization';
import { cacheTemporalKey, clearTkCache, ccmpDecryptFrames } from '../src/lib/ccmp-run';
import { derivePmk, derivePtk, hexToBytes, macToBytes, verifyEapolMic, eapolKeyVersion } from '../src/lib/wpa-crypto';

const UJI = '/home/project/tmp/real/uji_office.pcap';
const WPA = '/home/project/tmp/real/wpa-Induction.pcap';

function load(path: string): ArrayBuffer {
  const b = readFileSync(path);
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

const top = <K>(m: Map<K, number>, n = 8) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);

describe('真实抓包 A：Zenodo UJI Office 探针请求', () => {
  it('解析与统计合理', () => {
    if (!existsSync(UJI)) return void console.warn('[skip] 缺', UJI);
    const buf = load(UJI);
    const s = analyzePcap(buf, 'uji_office.pcap', buf.byteLength);
    const byStatus = new Map<string, number>();
    for (const a of s.anomalies) byStatus.set(a.type, (byStatus.get(a.type) ?? 0) + 1);
    const bands = new Map<string, number>();
    const sub = new Map<string, number>();
    const chs = new Map<string, number>();
    let withCh = 0, withRssi = 0, withSsid = 0, apMacSet = new Set<string>();
    for (const f of s.frames) {
      bands.set(String(f.band ?? '-'), (bands.get(String(f.band ?? '-')) ?? 0) + 1);
      const k = `${f.fcType}/${f.subtype}`;
      sub.set(k, (sub.get(k) ?? 0) + 1);
      chs.set(String(f.channel ?? '-'), (chs.get(String(f.channel ?? '-')) ?? 0) + 1);
      if (f.channel) withCh++;
      if (f.signalDbmHint !== undefined) withRssi++;
      if (f.ssid) withSsid++;
      if (f.apMac) apMacSet.add(f.apMac);
    }
    const util = analyzeApUtilization(s.frames).slice(0, 5);
    console.log('[uji] linktype=%d 帧=%d/%d 跳过=%d 流=%d 异常=%d 时长=%dh AP数=%d',
      s.linktype, s.parsedFrames, s.totalFrames, s.skippedFrames ?? 0, s.flows.length, s.anomalies.length,
      Math.round((s.captureEnd - s.captureStart) / 3600000), apMacSet.size);
    console.log('[uji] warnings=', s.warnings.slice(0, 3), 'parseErrors=', (s.parseErrors ?? []).slice(0, 3));
    console.log('[uji] 帧类型(type/subtype)=', top(sub));
    console.log('[uji] 信道=', top(chs), '有信道帧=%d 有RSSI帧=%d 有SSID帧=%d', withCh, withRssi, withSsid);
    console.log('[uji] 频段=', [...bands.entries()], '异常TOP=', top(byStatus, 5));
    console.log('[uji] AP利用率 TOP=', util.map((u) => `${u.apMac}:ch${u.channel ?? '-'}/${u.band ?? '-'}:${u.airtimeUtilPct.toFixed(1)}% retry=${u.retryPct.toFixed(1)}%`).join(' '));
    const f0 = s.frames[0];
    console.log('[uji] 首帧 ch=%s freq=%s band=%s rssi=%s ssid=%s cap=%s svc=%s',
      f0?.channel, f0?.channelFreqMHz, f0?.band, f0?.signalDbmHint, f0?.ssid, f0?.capturedLen, f0?.serviceHint);
    expect(s.parsedFrames).toBeGreaterThan(0);
  });
});

describe('真实抓包 B：Wireshark wpa-Induction（WPA2 四次握手）', () => {
  it('握手提取、MIC 校验与 CCMP 解密', () => {
    if (!existsSync(WPA)) return void console.warn('[skip] 缺', WPA);
    const buf = load(WPA);
    const s = analyzePcap(buf, 'wpa-Induction.pcap', buf.byteLength);
    const reader = makeFrameReader(buf);
    const hs = extractHandshakes(s.frames, reader);
    const ssids = [...new Set(s.frames.map((f) => f.ssid).filter(Boolean))] as string[];
    const aps = [...new Set(s.frames.map((f) => f.apMac).filter(Boolean))] as string[];
    const eapolFrames = s.frames.filter((f) => f.eapol);
    console.log('[wpa] linktype=%d 帧=%d 流=%d 异常=%d eapol帧=%d 加密帧=%d',
      s.linktype, s.parsedFrames, s.flows.length, s.anomalies.length, eapolFrames.length,
      s.frames.filter((f) => f.encrypted).length);
    console.log('[wpa] SSID=', ssids, 'AP=', aps.slice(0, 4));
    console.log('[wpa] 握手=', JSON.stringify(hs.map((h) => ({
      ap: h.apMac, sta: h.staMac, m1: h.msg1Frame, m2: h.msg2Frame, m3: h.msg3Frame, m4: h.msg4Frame,
      anonce: !!h.anonce, snonce: !!h.snonce, mic: !!h.mic, pmkid: h.pmkid, complete: h.complete,
    })), null, 1));
    const st: Record<string, number> = {};
    for (const a of s.anomalies) st[a.type] = (st[a.type] ?? 0) + 1;
    console.log('[wpa] 异常分布=', st);
    const util = analyzeApUtilization(s.frames).slice(0, 4);
    console.log('[wpa] AP利用率=', util.map((u) => `${u.apMac}:ch${u.channel ?? '-'}/${u.grade ?? '-'}:${u.airtimeUtilPct.toFixed(1)}% retry=${u.retryPct.toFixed(1)}%`).join(' '));

    const complete = hs.filter((h) => h.complete && h.anonce && h.snonce);
    const SSID = ssids[0] ?? 'Induction';
    const pmk = derivePmk('Induction', SSID);
    let micOk = 0;
    for (const h of complete) {
      const f2 = s.frames.find((f) => f.index === h.msg2Frame);
      const bytes = f2 ? reader(f2) : null;
      const frame = bytes ? eapolFrameOf(bytes, s.linktype) : null;
      const ptk = derivePtk(pmk, macToBytes(h.apMac), macToBytes(h.staMac), hexToBytes(h.anonce!), hexToBytes(h.snonce!));
      const ok = frame ? verifyEapolMic(ptk.subarray(0, 16), frame) : false;
      if (ok) micOk++;
      console.log('[wpa] 握手 AP=%s STA=%s SSID=%s MIC=%s 帧长=%d 版本=%d',
        h.apMac, h.staMac, SSID, ok, frame?.length ?? -1, frame ? eapolKeyVersion(frame) : -1);
    }
    clearTkCache();
    for (const h of complete) cacheTemporalKey(h.staMac, h.apMac, pmk, h);
    const pairs = complete.map((h) => ({ staMac: h.staMac, apMac: h.apMac, via: 'passphrase' as const }));
    const enc = s.frames.filter((f) => f.encrypted && !f.eapol && f.fcType === 2).length;
    const n = ccmpDecryptFrames(s.frames, buf, pairs);
    const dec = s.frames.filter((f) => f.decrypted);
    console.log('[wpa] 加密候选帧=%d 解密成功=%d MIC通过=%d/%d', enc, n, micOk, complete.length);
    console.log('[wpa] 明文样例:');
    for (const f of dec.slice(0, 8)) {
      console.log('  #%d %s | %s', f.index, f.decSummary ?? '-', (f.decAscii ?? '').slice(0, 60));
    }
    const ascii = dec.map((f) => f.decAscii ?? '').join('\n');
    console.log('[wpa] 明文里出现 HTTP/1. 次数=%d，arp 次数=%d', (ascii.match(/HTTP\/1\./g) ?? []).length, (ascii.match(/who-has/g) ?? []).length);
    expect(complete.length).toBeGreaterThan(0);
    expect(micOk).toBeGreaterThan(0);
    expect(n).toBeGreaterThan(0);
  });
});
