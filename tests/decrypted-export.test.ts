// ============ 解密明文 → Ethernet pcap 导出：沙箱白盒测试闭环 ============
// 复刻浏览器端完整链路：合成 eapol-decrypt 场景 → extractHandshakes 提取握手 →
// derivePmk/derivePtk + verifyEapolMic（真实 MIC 校验，非绕过）→ cacheTemporalKey →
// ccmpDecryptFrames 分片泵 → buildDecryptedPcap → 解析产物验证 Ethernet II 结构。
import { describe, it, expect } from 'vitest';
import { parsePcap } from '../src/lib/pcap-parser';
import { extractHandshakes, makeFrameReader } from '../src/lib/eapol-extract';
import { derivePmk, derivePtk, verifyEapolMic, macToBytes, hexToBytes } from '../src/lib/wpa-crypto';
import { cacheTemporalKey, ccmpDecryptFrames, clearTkCache } from '../src/lib/ccmp-run';
import { buildDecryptedPcap } from '../src/lib/decrypted-export';
import type { AppState } from '../src/lib/analysis-store';
import { WPA_PASSPHRASE, WPA_SSID } from '../src/lib/demo-scenarios/eapol-decrypt';

async function buildSession() {
  const { buildDemoPcap } = await import('../src/lib/demo-library');
  const buf = await buildDemoPcap('eapol-decrypt');
  if (!buf) throw new Error('demo pcap 合成失败');
  const r = parsePcap(buf);
  const reader = makeFrameReader(buf);
  const handshakes = extractHandshakes(r.frames, reader);
  // —— 与 runKeys 同口径：口令 → PMK → PTK → msg2 MIC 校验 → 缓存 TK ——
  const installed: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }> = [];
  for (const hs of handshakes) {
    if (!hs.complete || !hs.anonce || !hs.snonce || !hs.mic) continue;
    const pmk = derivePmk(WPA_PASSPHRASE, WPA_SSID);
    const ptk = derivePtk(pmk, macToBytes(hs.apMac), macToBytes(hs.staMac), hexToBytes(hs.anonce), hexToBytes(hs.snonce));
    const f = r.frames.find((x) => x.index === hs.msg2Frame);
    if (!f) continue;
    const bytes = reader(f);
    if (!bytes) continue;
    // EAPOL 帧：SNAP 起点 off=hdr+8，帧从 off 起（含 4B EAPOL 头），长度以 bodyLength 为准（与 eapolFrameOf 一致）
    const snapOff = findSnap(bytes, f.linktype);
    if (snapOff < 0) continue;
    const eapolLen = (bytes[snapOff + 2] << 8) | bytes[snapOff + 3];
    const eapolFrame = bytes.subarray(snapOff, Math.min(bytes.length, snapOff + 4 + (eapolLen > 0 ? eapolLen : 124)));
    if (!verifyEapolMic(ptk.subarray(0, 16), eapolFrame)) continue;
    cacheTemporalKey(hs.staMac, hs.apMac, pmk, hs);
    installed.push({ staMac: hs.staMac, apMac: hs.apMac, via: 'passphrase', micOk: true });
  }
  return { buf, frames: r.frames, linktype: r.linktype, installed };
}

/** SNAP 起点定位（与 analysis-store.findEapolOff 同口径：返回 aa aa 处，即 hdr+8） */
function findSnap(d: Uint8Array, lt: number): number {
  if (lt === 1) return ((d[12] << 8) | d[13]) === 0x888e ? 14 : -1;
  if (lt !== 0 && lt !== 127 && lt !== 105) return -1;
  if (d.length < 24) return -1;
  const fc = d[0] | (d[1] << 8);
  const toDS = !!(fc & 0x0100), fromDS = !!(fc & 0x0200);
  const type = (fc >> 2) & 3, subtype = (fc >> 4) & 15;
  let hdr = toDS && fromDS ? 30 : 24;
  if (type === 2 && subtype >= 8 && !(toDS && fromDS)) hdr = 26;
  if (d.length < hdr + 8) return -1;
  if (d[hdr] === 0xaa && d[hdr + 1] === 0xaa && ((d[hdr + 6] << 8) | d[hdr + 7]) === 0x888e) return hdr + 8;
  return -1;
}

describe('解密明文 pcap 导出（白盒闭环）', () => {
  it('MIC 校验通过后全量解密并产出合法 Ethernet pcap', async () => {
    clearTkCache();
    const { buf, frames, linktype, installed } = await buildSession();
    expect(installed.length).toBeGreaterThan(0); // 真实 MIC 校验必须通过（非绕过）
    // 只统计数据帧：四次握手的 EAPOL 帧虽置 Protected 位，但载荷是明文 SNAP，
    // 按 ccmp-run 的约定不参与数据解密（isCandidate 直接排除）
    const encrypted = frames.filter((f) => f.encrypted && !f.eapol);
    expect(encrypted.length).toBeGreaterThan(0);
    // 分片泵直到无新增（等价 DECRYPT_CONTINUE 循环）
    let added = Infinity;
    while (added > 0) added = ccmpDecryptFrames(frames, buf, installed, 1200);
    const decrypted = frames.filter((f) => f.decrypted);
    expect(decrypted.length).toBe(encrypted.length);

    const state = { summary: { fileName: 'demo_eapol_decrypt.pcap', linktype }, frames, byIdx: new Map(frames.map((f) => [f.index, f])), source: buf, fileHandle: null } as unknown as AppState;
    const res = await buildDecryptedPcap(state);
    expect(res).not.toBeNull();
    expect(res!.count).toBe(encrypted.length);

    // —— 解析产物：全局头 + 每帧 Ethernet II 结构断言 ——
    const ab = await res!.blob.arrayBuffer();
    const dv = new DataView(ab);
    const u8 = new Uint8Array(ab);
    expect(dv.getUint32(0, true)).toBe(0xa1b2c3d4); // magic
    expect(dv.getUint16(20, true)).toBe(1); // LINKTYPE_ETHERNET
    let off = 24;
    let n = 0;
    while (off + 16 <= ab.byteLength) {
      const capLen = dv.getUint32(off + 8, true);
      const eth = u8.subarray(off + 16, off + 16 + capLen);
      expect(capLen).toBeGreaterThanOrEqual(14 + 20); // Eth + IPv4 最小
      const etherType = (eth[12] << 8) | eth[13];
      expect(etherType).toBe(0x0800); // LLC/SNAP 已正确转为 EtherType
      // 上行帧 dst=AP src=STA（wrapEthernet 方向约定）
      const dst = Array.from(eth.subarray(0, 6), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
      const src = Array.from(eth.subarray(6, 12), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
      expect([dst, src]).toContain('9C:2F:71:A4:5D:0B');
      expect([dst, src]).toContain('A4:83:E7:2B:1C:9F');
      // 内层 IPv4 版本位 + HTTP 明文可检索
      expect((eth[14] >> 4) & 0xf).toBe(4);
      n++;
      off += 16 + capLen;
    }
    expect(n).toBe(res!.count);
    const text = new TextDecoder().decode(u8);
    expect(text).toContain('GET /secret/api0.json'); // 解密明文确实落入导出文件
    expect(text).toContain('corp.example.com');
  });

  it('未应用密钥（TK 未缓存）时不产出文件', async () => {
    clearTkCache();
    const { buf, frames, linktype } = await buildSession();
    const state = { summary: { fileName: 'x.pcap', linktype }, frames, byIdx: new Map(frames.map((f) => [f.index, f])), source: buf, fileHandle: null } as unknown as AppState;
    // 帧尚未解密（decrypted 标记为空）→ 直接返回 null
    const res = await buildDecryptedPcap(state);
    expect(res).toBeNull();
  });
});
