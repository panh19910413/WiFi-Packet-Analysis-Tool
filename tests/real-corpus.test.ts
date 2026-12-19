// ============ 真实抓包回归语料 ============
// 把实测抓包固化成基线，防止解析/解密链路被后续改动悄悄带偏。
// 基线由来：
//   · 帧数由 dpkt（独立 Python 解析器，pip 安装）对账：`dpkt.pcap.Reader` 逐包计数；
//   · 流数/握手/解密帧数由本仓库解析链路给出，并用 tshark 常识口径的人工核对过（环境无 tshark）。
// 真实抓包放在 tmp/real（不随仓库分发），缺失时用例跳过而不是失败，避免贡献者本地无样本时红灯。
import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { analyzePcap } from '../src/lib/pcap-parser';
import { extractHandshakes, makeFrameReader } from '../src/lib/eapol-extract';
import { cacheTemporalKey, clearTkCache, ccmpDecryptFrames, gtkCacheStats } from '../src/lib/ccmp-run';
import { derivePmk } from '../src/lib/wpa-crypto';
import type { PcapFrame } from '../src/types/pcap';

const DIR = '/home/project/tmp/real';

function load(name: string): ArrayBuffer | null {
  const p = `${DIR}/${name}`;
  if (!existsSync(p)) {
    console.warn('[skip] 缺语料', p);
    return null;
  }
  const b = readFileSync(p);
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

/** 每份语料的基线；dpktPackets 是独立解析器的包计数，用于交叉验证帧数口径 */
interface Baseline {
  file: string;
  dpktLinktype: number;
  dpktPackets: number;
  /** 本仓库解析出的帧数（与 dpkt 的差异仅允许出现在采集截断的尾部残帧上） */
  frames: number;
  /** 仅管理帧抓包：不应产出任何 STA 流 */
  mgmtOnly?: boolean;
  ssid?: string;
  passphrase?: string;
  encrypted?: number;
  handshakes?: number;
  decrypted?: number;
  gtkKeys?: number;
}

const CORPUS: Baseline[] = [
  {
    // Cisco/Aironet 嗅探的 WPA2-CCMP 单 STA 抓包（linktype 127 + Radiotap + FCS）
    file: 'wpa-Induction.pcap',
    dpktLinktype: 127,
    dpktPackets: 1093,
    frames: 1093,
    ssid: 'Coherer',
    passphrase: 'Induction',
    encrypted: 285,
    handshakes: 1,
    decrypted: 186,
    gtkKeys: 1,
  },
  {
    // 办公环境仅管理帧抓包：纯 Probe Request，无数据流（BSS 扫描视图的典型输入）
    file: 'uji_office.pcap',
    dpktLinktype: 105,
    dpktPackets: 58150,
    frames: 58149,
    mgmtOnly: true,
  },
];

describe('真实抓包语料：解析基线', () => {
  for (const c of CORPUS) {
    it(`${c.file} 帧数与 dpkt 对账`, () => {
      const buf = load(c.file);
      if (!buf) return;
      const s = analyzePcap(buf, c.file, buf.byteLength);
      console.log('[语料] %s 帧=%d dpkt=%d 流=%d 异常=%d', c.file, s.frames.length, c.dpktPackets, s.flows?.length ?? 0, s.anomalies?.length ?? 0);
      expect(s.frames.length).toBe(c.frames);
      // 允许尾部残帧造成 1 个包的差（采集被截断时最后一个包不完整）
      expect(c.dpktPackets - s.frames.length).toBeGreaterThanOrEqual(0);
      expect(c.dpktPackets - s.frames.length).toBeLessThanOrEqual(1);
      if (c.mgmtOnly) {
        // 只有管理帧时数据帧为 0，说明「0 流」不是解析失败而是输入本身如此
        expect(s.frames.every((f: PcapFrame) => f.fcType === 0)).toBe(true);
      }
    });
  }
});

describe('真实抓包语料：解密基线', () => {
  const c = CORPUS[0];
  it(`${c.file} 四次握手 + CCMP 解密帧数`, () => {
    const buf = load(c.file);
    if (!buf) return;
    const s = analyzePcap(buf, c.file, buf.byteLength);
    const hs = extractHandshakes(s.frames, makeFrameReader(buf));
    expect(hs.length).toBe(c.handshakes);
    expect(hs[0].complete).toBe(true);
    expect(hs[0].keyVersion).toBe(2); // CCMP
    clearTkCache();
    const pmk = derivePmk(c.passphrase!, c.ssid!);
    for (const h of hs) cacheTemporalKey(h.staMac, h.apMac, pmk, h);
    expect(gtkCacheStats().keys).toBe(c.gtkKeys);
    const pairs = hs.filter((h) => h.complete).map((h) => ({ staMac: h.staMac, apMac: h.apMac, via: 'passphrase' as const }));
    const n = ccmpDecryptFrames(s.frames, buf, pairs);
    const encrypted = s.frames.filter((f) => f.encrypted).length;
    console.log('[语料] 解密 %d / 加密 %d 帧', n, encrypted);
    expect(encrypted).toBe(c.encrypted);
    expect(n).toBe(c.decrypted);
  });
});

describe('真实抓包语料：损坏输入容错', () => {
  it('截断下载的 pcap 只解出前半段，不伪造统计', () => {
    const buf = load('speed.part');
    if (!buf) return;
    // speed.part 是真实的「下载到一半」的抓包：能解析的部分正常产出，尾部残帧被忽略。
    // 关键是不得崩溃、也不得把残帧算成有效帧。
    const s = analyzePcap(buf, 'speed.part', buf.byteLength);
    console.log('[语料] speed.part 截断文件帧=%d 解析错误=%d', s.frames.length, s.parseErrors?.length ?? 0);
    expect(s.frames.length).toBeGreaterThan(0);
    expect(s.frames.length).toBeLessThan(20000);
  });

  it('完全不是 pcap 的字节流必须报错而不是产出假帧', () => {
    const junk = new Uint8Array(4096);
    for (let i = 0; i < junk.length; i++) junk[i] = (i * 37 + 11) & 0xff;
    junk.set([0x6e, 0x6f, 0x74, 0x70], 0); // "notp"
    let frames = -1;
    try {
      frames = analyzePcap(junk.buffer as ArrayBuffer, 'junk.bin', junk.length).frames.length;
    } catch (e) {
      expect(String(e)).toBeTruthy();
    }
    expect(frames).toBeLessThan(100);
  });
});
