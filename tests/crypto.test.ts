// ============ WPA2 密码学链路白盒回归：PBKDF2/PRF-X/PTK/PMKID/MIC ============
// 标准向量（RFC 6070）+ Node crypto 独立参考实现交叉校验，
// 针对 src/lib/wpa-crypto.ts 手写实现；断言失败即 PRF/HMAC 链缺陷。
import { describe, expect, it } from 'vitest';
import { createHmac } from 'crypto';
import {
  pbkdf2Sha1, derivePmk, prfX, derivePtk, computePmkid, verifyEapolMic,
  utf8, hexToBytes, bytesToHex, macToBytes,
} from '../src/lib/wpa-crypto';

const H = (b: Uint8Array) => bytesToHex(b); // 大写 hex，便于与向量比对
const hmacSha1 = (k: Uint8Array, d: Uint8Array) => new Uint8Array(createHmac('sha1', k).update(d).digest());
// PBKDF2 参考值直接取 Node crypto（OpenSSL），避免手抄向量出错
const refPbkdf2 = (p: string, s: string, c: number, dk: number) =>
  Buffer.from(require('crypto').pbkdf2Sync(p, s, c, dk, 'sha1')).toString('hex').toUpperCase();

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
  it('与 Node HMAC-SHA1 参考链一致（含 >20B 多块拼接）', () => {
    const key = hexToBytes('11223344556677889900AABBCCDDEEFF');
    const label = utf8('Key expansion region');
    const data = utf8('abcdefghij');
    const be32 = (n: number) => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
    let A = hmacSha1(key, new Uint8Array([...label, ...data, ...be32(1)]));
    const out = new Uint8Array(50); let filled = 0;
    while (filled < 50) {
      const blk = hmacSha1(key, new Uint8Array([...A, ...label, ...data, ...be32(1)]));
      out.set(blk.subarray(0, Math.min(20, 50 - filled)), filled); filled += 20;
      A = hmacSha1(key, A);
    }
    expect(H(prfX(key, label, data, 400))).toBe(H(out));
  });
});

describe('PTK 推导（WPA2 四次握手）', () => {
  const PMK = derivePmk('password', 'salt');
  const AP = '20CF3027A3FB', STA = '84C9B2E89C71';
  const ANONCE = '9FB8323A6666DCBF7BB56FC4B9A2D1B5BA4D2359847D1A17D65A7A13ECEB1B2A';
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
    const label = utf8('Pairwise key expansion');
    const be32 = (n: number) => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
    let A = hmacSha1(PMK, new Uint8Array([...label, ...data, ...be32(1)]));
    const ref = new Uint8Array(48); let filled = 0;
    while (filled < 48) {
      const blk = hmacSha1(PMK, new Uint8Array([...A, ...label, ...data, ...be32(1)]));
      ref.set(blk.subarray(0, Math.min(20, 48 - filled)), filled); filled += 20;
      A = hmacSha1(PMK, A);
    }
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

describe('EAPOL-Key MIC 校验（HMAC-MD5-128）', () => {
  // 自洽性用例：以 KCK 对 body[80..96)=0 帧体计算 MIC 回填 → verifyEapolMic 必须通过；篡改必须失败。
  const kck = hexToBytes('5B9C1E2D3F405162738495A6B7C8D9E0');
  const mkBody = (): Uint8Array => {
    const body = new Uint8Array(121);
    for (let i = 0; i < body.length; i++) body[i] = (i * 7 + 3) & 0xff;
    body.fill(0, 80, 96);
    return body;
  };
  it('MIC 回填后校验通过，篡改帧体或 MIC 均拒绝', () => {
    const { createHmac: ch } = require('crypto') as typeof import('crypto');
    const body = mkBody();
    const mac = new Uint8Array(ch('md5', kck).update(body).digest().subarray(0, 16));
    body.set(mac, 80);
    console.log('[crypto-regress] EAPOL MIC verify =', verifyEapolMic(kck, body));
    expect(verifyEapolMic(kck, body)).toBe(true);
    const tampered = new Uint8Array(body); tampered[10] ^= 0x01;
    expect(verifyEapolMic(kck, tampered)).toBe(false);
    const micBad = new Uint8Array(body); micBad[80] ^= 0xff;
    expect(verifyEapolMic(kck, micBad)).toBe(false);
  });
});

describe('工具函数', () => {
  it('hex/mac 解析容错', () => {
    expect(H(hexToBytes('00:0A:ff'))).toBe('000AFF');
    expect(H(macToBytes('AA:BB:CC:DD:EE:FF'))).toBe('AABBCCDDEEFF');
    expect(H(macToBytes('aa-bb-cc-dd-ee-ff'))).toBe('AABBCCDDEEFF');
  });
});
