// ============ 组密钥（GTK）提取：从 M3 的 Key Data 里解出组播密钥 ============
// 802.11 的 GTK 由 AP 在四次握手 msg3（Group Key Handshake 同理）的 Key Data 中下发。
// Key Data 是一串 KDE（Key Data Encapsulation）元素，结构同样是 id + len + body：
//   GTK KDE = dd 26 00 0f ac 01 | KeyID & 0x03 | Reserved | GTK(16/32B)
// 注意 type 字节是 1（RSN Key Data 里的 GTK 封装），**不是 4**——4 是 PMKID，
// 早期按 4 判定时真实抓包的 GTK 一律扫不到，组播帧全部解不出。
// 若 msg3 的 Key Information bit12（0x1000）置位，整个 Key Data 被 KEK 以
// NIST AES Key Wrap（RFC 3394）封装过，必须先 unwrap 再找 KDE。
import { aesKeyUnwrap } from './keyunwrap';

/** Key Information 的 bit12：Key Data 已用 KEK 封装（NIST AES Key Wrap） */
export const KEY_INFO_ENCRYPTED_DATA = 0x1000;

/** 解出的组密钥 */
export interface GroupKey {
  /** 组密钥索引 0..3（CCMP 头里的 KeyID 与之对应；0 在规范里保留给单播配对密钥，实测部分 AP 仍下发改 GTK） */
  keyId: number;
  /** 组密钥本体：16B 为 CCMP/WEP，32B 为 TKIP（前 16B TK + 两个方向各 8B Michael 密钥） */
  gtk: Uint8Array;
}

/**
 * 在（可能已解封的）Key Data 中扫描 GTK KDE。
 * @param data 已解封或本就未封装的 Key Data
 */
export function parseGtkKde(data: Uint8Array): GroupKey[] {
  const out: GroupKey[] = [];
  let p = 0;
  while (p + 2 <= data.length) {
    const id = data[p];
    const len = data[p + 1];
    const body = p + 2;
    if (body + len > data.length) break; // length tag 与实际数据不符：停止遍历，已解出的保留
    // vendor specific(0xdd) + len≥22 + OUI 00:0f:ac + type 1(GTK)
    if (id === 0xdd && len >= 22 && data[body] === 0x00 && data[body + 1] === 0x0f && data[body + 2] === 0xac && data[body + 3] === 0x01) {
      const keyId = data[body + 4] & 0x03;
      // body 布局：OUI(3) + type(1) + keyId(1) + reserved(1) = 6 字节，GTK 紧随其后
      const gtk = new Uint8Array(data.subarray(body + 6, body + len));
      if (gtk.length >= 16) out.push({ keyId, gtk });
    }
    p = body + len;
  }
  return out;
}

/**
 * 从 msg3 的 Key Data 里取出 GTK。
 * @param keyData M3 Key Data 原始字节
 * @param keyInfo M3 的 Key Information（bit12 决定是否 unwrap）
 * @param kek     PTK[16,32) 的 16 字节 KEK；未安装 PMK 时传 null
 * @returns 解出的组密钥；Key Data 里没有 GTK KDE 时返回空数组
 */
export function extractGtk(
  keyData: Uint8Array | null | undefined,
  keyInfo: number,
  kek?: Uint8Array | null,
): GroupKey[] {
  if (!keyData || keyData.length === 0) return [];
  const wrapped = (keyInfo & KEY_INFO_ENCRYPTED_DATA) !== 0;
  if (wrapped) {
    if (!kek || kek.length !== 16) return []; // 没有 KEK 就无从解封，不能按明文硬扫密文
    const plain = aesKeyUnwrap(kek, keyData);
    // unwrap 失败说明 Key Data 与当前 PTK 不匹配（如 M3 被重传替换、KEK 已轮换）：
    // 此时按明文硬扫只会把密文随机字节当成 GTK，产出大量「解出乱码」的假明文
    return plain ? parseGtkKde(plain) : [];
  }
  // 未封装（WPA 早期实现与部分厂商 AP 不下发 bit12）时直接按明文 KDE 扫描
  return parseGtkKde(keyData);
}
