// ============ NIST AES Key Wrap（RFC 3394）：解开 EAPOL-Key 的封装 Key Data ============
// WPA2 的 msg3 在 Key Information bit12 置位时，Key Data 用 KEK（PTK 的 [16,32) 字节）
// 做过 AES Key Wrap。GTK 就藏在解封后的 KDE 里，不先解封直接扫会读到密文。
//
// 算法（RFC 3394 §2.2.2 Unwrap）：
//   输入 C = A | R[i]（A 是 8 字节完整性检测值，初值 A6A6A6A6A6A6A6A6）
//   for j = 5 downto 0: for i = n downto 1:
//     B = AES-1(K, (A ^ t) | R[i])，A = MSB64(B)，R[i] = LSB64(B)
//   校验 A == A6A6A6A6A6A6A6A6
//
// wpa-crypto 只实现了 AES 加密方向（CCMP 用不到解密方向），这里补齐解密轮：
// 逆 SBOX + 逆列混合 + 逆行移位。单独成文件便于与主密码学模块解耦测试。
import { aesDecryptBlock, aesExpandKeyForUnwrap } from './wpa-crypto';

const IV = Uint8Array.of(0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6);

/**
 * @param kek  16 或 32 字节 KEK（WPA2-CCMP 为 16 字节）
 * @param data 密文：长度必须是 8 的倍数且 ≥16
 * @returns 明文；长度非法或完整性校验失败返回 null
 */
export function aesKeyUnwrap(kek: Uint8Array, data: Uint8Array): Uint8Array | null {
  if (kek.length !== 16 && kek.length !== 32) return null;
  if (data.length < 16 || data.length % 8 !== 0) return null;
  const rk = aesExpandKeyForUnwrap(kek);
  const n = data.length / 8 - 1;
  let a = new Uint8Array(data.subarray(0, 8));
  const r: Uint8Array[] = [];
  for (let i = 0; i < n; i++) r.push(new Uint8Array(data.subarray((i + 1) * 8, (i + 2) * 8)));
  const buf = new Uint8Array(16);
  // 计数器 t 按 64 位大端异或到 A 上。这里必须用除法逐字节取，
  // 不能写 `t >>> (8 * n)`：JS 的位移次数按 32 取模，`t >>> 32` 等价 `t >>> 0`，
  // 会把 t 的低字节重复异或到错误字节位，导致每次解封的 A 校验必然失败。
  const writeT = (t: number) => {
    let v = t;
    for (let k = 7; k >= 0; k--) { buf[k] = v & 0xff; v = Math.floor(v / 256); }
  };
  for (let j = 5; j >= 0; j--) {
    for (let i = n; i >= 1; i--) {
      writeT(n * j + i);
      for (let k = 0; k < 8; k++) buf[k] ^= a[k];
      buf.set(r[i - 1], 8);
      const b = aesDecryptBlock(rk, buf);
      a = b.slice(0, 8);
      r[i - 1] = b.slice(8, 16);
    }
  }
  for (let k = 0; k < 8; k++) if (a[k] !== IV[k]) return null;
  const out = new Uint8Array(n * 8);
  for (let i = 0; i < n; i++) out.set(r[i], i * 8);
  return out;
}
