// ============ WPA2 端到端解密回归：EAPOL 提取 → PTK 推导 → CCMP 解密 ============
// 场景 eapol-decrypt 由 demo-scenarios/eapol-decrypt.ts 用真实密码学管线合成，
// 本测试走与 UI 相同的链路：extractHandshakes → cacheTemporalKey → ccmpDecryptFrames。
import { describe, expect, it } from 'vitest';
import { analyzePcap, getFrameBytes } from '../src/lib/pcap-parser';
import { buildDemoPcap } from '../src/lib/demo-library';
import { extractHandshakes, makeFrameReader } from '../src/lib/eapol-extract';
import { cacheTemporalKey, clearTkCache, ccmpDecryptFrames } from '../src/lib/ccmp-run';
import { derivePmk, derivePtk, macToBytes, hexToBytes, ccmpDecrypt } from '../src/lib/wpa-crypto';

describe('WPA2 四次握手提取 + CCMP 端到端解密', () => {
  it('eapol-decrypt 场景可解析且含 EAPOL 帧', async () => {
    const buf = await buildDemoPcap('eapol-decrypt');
    expect(buf).not.toBeNull();
    const sum = analyzePcap(buf!, 'demo_eapol_decrypt.pcap', buf!.byteLength);
    const eapolFrames = sum.frames.filter((f) => f.eapol);
    console.log('[decrypt-regress] total frames =', sum.totalFrames, 'eapol =', eapolFrames.length);
    expect(eapolFrames.length).toBeGreaterThanOrEqual(4);
  });

  it('extractHandshakes 识别完整 msg1+msg2 并给出 anonce/snonce', async () => {
    const buf = await buildDemoPcap('eapol-decrypt');
    const sum = analyzePcap(buf!, 'x.pcap', buf!.byteLength);
    const reader = makeFrameReader(buf!);
    const hs = extractHandshakes(sum.frames as never, reader);
    console.log('[decrypt-regress] handshakes =', hs.map((h) => `${h.id}:${h.complete ? 'full' : 'partial'} m1=${h.msg1Frame} m2=${h.msg2Frame}`));
    const full = hs.find((h) => h.complete);
    expect(full, '未找到完整握手').toBeTruthy();
    expect(full!.anonce).toHaveLength(64);
    expect(full!.snonce).toHaveLength(64);
    expect(full!.pmkid).toBeTruthy();
  });

  it('口令派生 PMK → TK 缓存 → CCMP 解密还原 HTTP 明文', async () => {
    const buf = await buildDemoPcap('eapol-decrypt');
    const sum = analyzePcap(buf!, 'x.pcap', buf!.byteLength);
    const reader = makeFrameReader(buf!);
    const hs = extractHandshakes(sum.frames as never, reader);
    const full = hs.find((h) => h.complete)!;
    // 与场景侧一致的口令/SSID 派生 PMK（PBKDF2-SHA1 4096 轮）
    const pmk = derivePmk('testpass123', 'DemoWiFi');
    clearTkCache();
    cacheTemporalKey(full.staMac, full.apMac, pmk, full);
    // EAPOL 握手帧虽置 Protected 位但载荷为明文 SNAP，不参与数据解密；只统计真实 CCMP 密文帧
    const encFrames = sum.frames.filter((f) => f.encrypted && !f.eapol && f.fcType === 2);
    console.log('[decrypt-regress] encrypted frames =', encFrames.length, 'sta/ap =', full.staMac, full.apMac);
    expect(encFrames.length).toBe(6);
    const n = ccmpDecryptFrames(sum.frames as never, buf!, [{ staMac: full.staMac, apMac: full.apMac, via: 'passphrase' }]);
    console.log('[decrypt-regress] decrypted =', n, 'summary =', sum.frames.find((f) => f.decrypted)?.decSummary);
    expect(n).toBe(encFrames.length); // MIC 全部通过 → 密文帧全部解密
    const dec = sum.frames.find((f) => f.decrypted)!;
    // 测试侧独立复算 TK（已验证与管线一致），现场解密首帧密文
    const ptk = derivePtk(pmk, macToBytes(full.apMac), macToBytes(full.staMac), hexToBytes(full.anonce!), hexToBytes(full.snonce!));
    const tk = ptk.subarray(32, 48);
    const b = getFrameBytes(buf!, dec)!;
    // CCMP 的 nonce/AAD 依赖真实 802.11 头（FC/A1/A2/SC/QoS TID），不再用「prio + 单个 MAC」的旧签名：
    // 旧签名无法表达 A1 与 Sequence Control，任何真实抓包都会因 AAD 不完整而 MIC 校验失败。
    // 帧是 QoS 数据帧（subtype 8）：头 24B + QoS 2B = 26B，CCMP header 紧随其后，body 从 34 起。
    // PN 在 nonce 里是 PN5..PN0（高位在前），CCMP 头存储是 PN0 在前，两者相反
    const pn = new Uint8Array([b[33], b[32], b[31], b[30], b[27], b[26]]);
    const pt = ccmpDecrypt(tk, {
      fc: b.subarray(0, 2),
      a1: b.subarray(4, 10),
      a2: b.subarray(10, 16),
      a3: b.subarray(16, 22),
      sc: b.subarray(22, 24),
      tid: b[24] & 0x0f,
    }, pn, b.subarray(34))!;
    console.log('[decrypt-regress] manual pt[0..8] =', Array.from(pt.subarray(0, 8), (x) => x.toString(16).padStart(2, '0')).join(' '), 'len =', pt.length);
    expect(dec.decSummary).toContain('HTTP');
    expect(dec.decAscii).toContain('GET /secret/api0.json');
    expect(dec.decAscii).toContain('corp.example.com');
  });

  it('错误口令无法解密（MIC 校验拦截）', async () => {
    const buf = await buildDemoPcap('eapol-decrypt');
    const sum = analyzePcap(buf!, 'x.pcap', buf!.byteLength);
    const reader = makeFrameReader(buf!);
    const hs = extractHandshakes(sum.frames as never, reader);
    const full = hs.find((h) => h.complete)!;
    const badPmk = derivePmk('wrong-pass-000', 'DemoWiFi');
    clearTkCache();
    cacheTemporalKey(full.staMac, full.apMac, badPmk, full);
    const n = ccmpDecryptFrames(sum.frames as never, buf!, [{ staMac: full.staMac, apMac: full.apMac, via: 'passphrase' }]);
    console.log('[decrypt-regress] wrong-pmk decrypted =', n);
    expect(n).toBe(0);
    clearTkCache();
  });
});
