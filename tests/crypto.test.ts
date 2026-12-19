// ============ WPA2 密码学链路白盒回归：PBKDF2/PRF-X/PTK/PMKID/MIC ============
// 标准向量（RFC 6070）+ Node crypto 独立参考实现交叉校验，
// 针对 src/lib/wpa-crypto.ts 手写实现；断言失败即 PRF/HMAC 链缺陷。
//
// 注意（本轮修正）：旧版参考实现照抄了错误的「A||B||be32(1)」公式，属于自证自洽，
// 所以 PRF-X 错了测试也全绿。现在参考侧严格按 IEEE 802.11-2016 12.7.1.2：
//   PRF-X(K,A,B) = HMAC-SHA1(K, A || 0x00 || B || i)，i 为单字节计数器，从 0 递增。
import { describe, expect, it } from 'vitest';
import { createHmac } from 'crypto';
import {
  pbkdf2Sha1, derivePmk, prfX, derivePtk, computePmkid, computeEapolMic, verifyEapolMic,
  utf8, hexToBytes, bytesToHex, macToBytes, EAPOL_MIC_OFFSET,
} from '../src/lib/wpa-crypto';

const H = (b: Uint8Array) => bytesToHex(b); // 大写 hex，便于与向量比对
const hmacSha1 = (k: Uint8Array, d: Uint8Array) => new Uint8Array(createHmac('sha1', k).update(d).digest());
// PBKDF2 参考值直接取 Node crypto（OpenSSL），避免手抄向量出错
const refPbkdf2 = (p: string, s: string, c: number, dk: number) =>
  Buffer.from(require('crypto').pbkdf2Sync(p, s, c, dk, 'sha1')).toString('hex').toUpperCase();

/** IEEE 802.11-2016 12.7.1.2 标准 PRF-X 参考实现（与项目实现互相独立） */
const refPrfX = (key: Uint8Array, label: Uint8Array, data: Uint8Array, len: number): Uint8Array => {
  const base = new Uint8Array([...label, 0x00, ...data]);
  const out = new Uint8Array(len);
  for (let i = 0, off = 0; off < len; i++, off += 20) {
    const blk = hmacSha1(key, new Uint8Array([...base, i & 0xff]));
    out.set(blk.subarray(0, Math.min(20, len - off)), off);
  }
  return out;
};

describe('PBKDF2-HMAC-SHA1 / PMK 派生', () => {
  it('c=1 与 RFC6070/Node 参考一致', () => {
    expect(H(pbkdf2Sha1(utf8('password'), utf8('salt'), 1, 20))).toBe(refPbkdf2('password', 'salt', 1, 20));
  });
  it('c=2 与 Node 参考一致', () => {
    expect(H(pbkdf2Sha1(utf8('password'), utf8('salt'), 2, 20))).toBe(refPbkdf2('password', 'salt', 2, 20));
  });
  it('c=4096 与 Node 参考一致（WPA-PSK 实际轮数）', () => {
    expect(H(pbkdf2Sha1(utf8('password'), utf8('salt'), 4096, 20))).toBe(refPbkdf2('password', 'salt', 4096, 20));
  });
  it('长口令+多块 dkLen=40 与 Node 参考一致', () => {
    expect(H(pbkdf2Sha1(utf8('this is a test using a longer passphrase'), utf8('salt'), 4096, 40)))
      .toBe(refPbkdf2('this is a test using a longer passphrase', 'salt', 4096, 40));
  });
  it('跨块 dkLen=25 截断正确', () => {
    const out = pbkdf2Sha1(utf8('password'), utf8('salt'), 4096, 25);
    expect(out.length).toBe(25);
    expect(H(out)).toBe(refPbkdf2('password', 'salt', 4096, 25));
  });
  it('derivePmk("password","salt") 等于 Node PBKDF2 32B 派生', () => {
    const pmk = derivePmk('password', 'salt');
    console.log('[crypto-regress] PMK =', H(pmk));
    expect(pmk.length).toBe(32);
    expect(H(pmk)).toBe(refPbkdf2('password', 'salt', 4096, 32));
  });
});

describe('PRF-X (IEEE 802.11)', () => {
  it('输出长度按 bits 向上取整', () => {
    const key = new Uint8Array(16).fill(0xab);
    expect(prfX(key, utf8('label'), utf8('data'), 100).length).toBe(13);
    expect(prfX(key, utf8('Pairwise key expansion'), utf8('x'), 384).length).toBe(48);
  });
  it('同输入确定性、改一位输入输出全变', () => {
    const key = hexToBytes('000102030405060708090a0b0c0d0e0f');
    const x = prfX(key, utf8('L'), utf8('D1'), 128);
    const y = prfX(key, utf8('L'), utf8('D2'), 128);
    expect(H(x)).toBe(H(prfX(key, utf8('L'), utf8('D1'), 128)));
    expect(H(x)).not.toBe(H(y));
  });
  it('与 IEEE 802.11 标准公式逐字节一致（A || 0x00 || B || i）', () => {
    const key = hexToBytes('11223344556677889900AABBCCDDEEFF');
    const label = utf8('Key expansion region');
    const data = utf8('abcdefghij');
    const mine = prfX(key, label, data, 400);
    console.log('[crypto-regress] PRF-X =', H(mine));
    expect(H(mine)).toBe(H(refPrfX(key, label, data, 50)));
  });
  it('索引按单字节递增（第 2 块不能用同一个计数器）', () => {
    const key = new Uint8Array(16).fill(0x11);
    const out = prfX(key, utf8('L'), utf8('D'), 320); // 需要 2 个块
    const blk0 = hmacSha1(key, new Uint8Array([...utf8('L'), 0x00, ...utf8('D'), 0x00]));
    const blk1 = hmacSha1(key, new Uint8Array([...utf8('L'), 0x00, ...utf8('D'), 0x01]));
    expect(H(out.subarray(0, 20))).toBe(H(blk0));
    expect(H(out.subarray(20, 40))).toBe(H(blk1));
    expect(H(out.subarray(0, 20))).not.toBe(H(out.subarray(20, 40)));
  });
});

describe('PTK 推导（WPA2 四次握手）', () => {
  const PMK = derivePmk('password', 'salt');
  const AP = '20CF3027A3FB', STA = '84C9B2E89C71';
  const ANONCE = '9FB8323A6666DCBF7BB56FC4B9A2D1B5BA4D2359847D1A17D65A7A13EB1B2A';
  const SNONCE = '00E04C5354415354415354415354415354415354415354415354415354415354';
  it('PTK 48 字节且与规范参考实现逐字节一致', () => {
    const ptk = derivePtk(PMK, hexToBytes(AP), hexToBytes(STA), hexToBytes(ANONCE), hexToBytes(SNONCE));
    expect(ptk.length).toBe(48);
    // IEEE 802.11 PRF-384：Min(MAC)||Max(MAC)||Min(nonce)||Max(nonce)，字节序比较
    const cmpB = (a: Uint8Array, b: Uint8Array) => {
      for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
      return a.length - b.length;
    };
    const apB = hexToBytes(AP), staB = hexToBytes(STA), anB = hexToBytes(ANONCE), snB = hexToBytes(SNONCE);
    const [mMin, mMax] = cmpB(apB, staB) < 0 ? [apB, staB] : [staB, apB];
    const [nMin, nMax] = cmpB(anB, snB) < 0 ? [anB, snB] : [snB, anB];
    const data = new Uint8Array([...mMin, ...mMax, ...nMin, ...nMax]);
    const ref = refPrfX(PMK, utf8('Pairwise key expansion'), data, 48);
    console.log('[crypto-regress] KCK =', H(ptk.subarray(0, 16)));
    expect(H(ptk)).toBe(H(ref));
  });
  it('MAC/nonce 参数交换后 Min/Max 排序保证结果不变', () => {
    const p1 = derivePtk(PMK, hexToBytes(AP), hexToBytes(STA), hexToBytes(ANONCE), hexToBytes(SNONCE));
    const p2 = derivePtk(PMK, hexToBytes(STA), hexToBytes(AP), hexToBytes(SNONCE), hexToBytes(ANONCE));
    expect(H(p1)).toBe(H(p2));
  });
});

describe('PMKID（HMAC-SHA1-128）', () => {
  it('与 Node crypto HMAC-SHA1 参考一致', () => {
    const aa = macToBytes('20:CF:30:27:A3:FB'), spa = macToBytes('84:C9:B2:E8:9C:71');
    const ref = hmacSha1(PMK_LOCAL(), new Uint8Array([...utf8('PMK Name'), ...aa, ...spa])).subarray(0, 16);
    const id = computePmkid(PMK_LOCAL(), aa, spa);
    expect(id.length).toBe(16);
    expect(H(id)).toBe(H(ref));
  });
});
function PMK_LOCAL(): Uint8Array { return derivePmk('password', 'salt'); }

describe('EAPOL-Key MIC 校验（覆盖整个 EAPOL 帧，算法按版本分派）', () => {
  // 真实抓包口径：MIC 覆盖「4B EAPOL 头 + Key Descriptor」，描述符内 MIC@77..92，
  // 版本是 Key Information 低 3 位（v1=TKIP/HMAC-MD5，v2=CCMP/HMAC-SHA1，v3=AES-CMAC 不支持）。
  // 旧实现固定 HMAC-MD5 + 只算描述符切片 + 偏移 78，三项都不成立：wpa-Induction.pcap 的 msg2
  // 用 v2 的 HMAC-SHA1 才能复现帧内 MIC（a462a702…），这也是真实抓包解密恒失败的直接原因。
  const kck = hexToBytes('5B9C1E2D3F405162738495A6B7C8D9E0');
  const mkFrame = (ver: number): Uint8Array => {
    const frame = new Uint8Array(4 + 117);
    frame[0] = 0x02; frame[1] = 0x03; frame[2] = 0; frame[3] = 117;
    for (let i = 4; i < frame.length; i++) frame[i] = (i * 7 + 3) & 0xff;
    frame[4] = 0x02; // RSN key descriptor
    frame[5] = (0x0100 | ver) >> 8; frame[6] = (0x0100 | ver) & 0xff; // MIC 位 + 版本
    frame.fill(0, 4 + EAPOL_MIC_OFFSET, 4 + EAPOL_MIC_OFFSET + 16);
    return frame;
  };
  it('MIC 偏移常量为描述符内 77', () => {
    expect(EAPOL_MIC_OFFSET).toBe(77);
  });
  it('v2（CCMP）用 HMAC-SHA1-128，与 Node crypto 参考一致', () => {
    const { createHmac: ch } = require('crypto') as typeof import('crypto');
    const frame = mkFrame(2);
    const ref = new Uint8Array(ch('sha1', kck).update(frame).digest().subarray(0, 16));
    const mic = computeEapolMic(kck, frame)!;
    expect(H(mic)).toBe(H(ref));
    frame.set(mic, 4 + EAPOL_MIC_OFFSET);
    console.log('[crypto-regress] v2 EAPOL MIC verify =', verifyEapolMic(kck, frame));
    expect(verifyEapolMic(kck, frame)).toBe(true);
    const tampered = new Uint8Array(frame); tampered[10] ^= 0x01;
    expect(verifyEapolMic(kck, tampered)).toBe(false);
    const micBad = new Uint8Array(frame); micBad[4 + EAPOL_MIC_OFFSET] ^= 0xff;
    expect(verifyEapolMic(kck, micBad)).toBe(false);
  });
  it('v1（TKIP）用 HMAC-MD5-128，与 Node crypto 参考一致', () => {
    const { createHmac: ch } = require('crypto') as typeof import('crypto');
    const frame = mkFrame(1);
    const ref = new Uint8Array(ch('md5', kck).update(frame).digest().subarray(0, 16));
    expect(H(computeEapolMic(kck, frame)!)).toBe(H(ref));
  });
  it('v3（AES-CMAC）不支持时返回 null 且不误判通过', () => {
    expect(computeEapolMic(kck, mkFrame(3))).toBeNull();
    expect(verifyEapolMic(kck, mkFrame(3))).toBe(false);
  });
});

describe('工具函数', () => {
  it('hex/mac 解析容错', () => {
    expect(H(hexToBytes('00:0A:ff'))).toBe('000AFF');
    expect(H(macToBytes('AA:BB:CC:DD:EE:FF'))).toBe('AABBCCDDEEFF');
    expect(H(macToBytes('aa-bb-cc-dd-ee-ff'))).toBe('AABBCCDDEEFF');
  });
});
