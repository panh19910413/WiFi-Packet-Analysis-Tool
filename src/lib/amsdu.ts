// ============ A-MSDU 子帧链拆解：把聚合帧还原成多个以太网 MSDU（纯函数，无内部依赖）============
/**
 * 为什么需要这一层：
 * 带 QoS 的数据帧若 QoS Control 的 A-MSDU Present 位置位，MSDU 区里不是「一个 LLC/SNAP」，
 * 而是若干个子帧首尾相接，每个子帧的结构是
 *   DA(6B) | SA(6B) | Length(2B, 大端，指其后的 MSDU 载荷长度) | MSDU 载荷（含 LLC/SNAP）
 * 把整段当成单个 SNAP 解析时，前 8 字节会被误读成 aa aa 03 00 00 00，EtherType 取到的是
 * 子帧长度字段的一部分（实测真实抓包里出现 0x80f3 这类根本不存在的 EtherType），
 * 后续 L3 解析整段错位，解密出来的明文摘要因此全是「EtherType 0xXXXX」。
 */

/** 单个 A-MSDU 子帧 */
export interface AmsduSubframe {
  /** 子帧在载荷内的字节偏移（相对 MSDU 区起点） */
  offset: number;
  /** 目的地址（子帧 DA，可能是组播/广播） */
  da: string;
  /** 源地址（子帧 SA） */
  sa: string;
  /** 子帧头里声明并已校验的载荷长度（不含 14B 子帧头） */
  length: number;
  /** 该子帧的 LLC/SNAP + L3 载荷 */
  payload: Uint8Array;
  /** 载荷内的 EtherType（SNAP 无 OUI 时为 SNAP 的 2 字节类型；非 SNAP 为 undefined） */
  ethertype?: number;
}

/** 拆解结果 */
export interface AmsduResult {
  subframes: AmsduSubframe[];
  /** 结构上是否可信：子帧长度字段必须首尾严丝合缝地铺满载荷，否则视为损坏 */
  valid: boolean;
  /** 损坏原因（人类可读），valid=true 时为 undefined */
  problem?: string;
  /** 未被任何子帧覆盖的尾部剩余字节数（尾填充/损坏时 > 0） */
  trailingBytes: number;
}

const MAC_OF = (b: Uint8Array, o: number): string =>
  Array.from(b.slice(o, o + 6), (x) => x.toString(16).padStart(2, '0')).join(':').toUpperCase();

/** 组播/广播地址：首字节最低位为 1（FF:FF:FF:FF:FF:FF、01:00:5E:xx、33:33:xx） */
export function isGroupAddress(mac: string): boolean {
  const first = parseInt(mac.slice(0, 2), 16);
  return Number.isFinite(first) && (first & 0x01) === 1;
}

/** 子帧头的固定长度：DA(6) + SA(6) + Length(2) */
export const AMSDU_SUBFRAME_HEADER_LEN = 14;

/**
 * 拆解一条 A-MSDU 子帧链。
 * @param msdu A-MSDU 载荷（已去掉 802.11 头 / QoS Control / CCMP 头；解密后的明文直接从 MSDU 首字节开始）
 * @param opts.maxSubframes 上限保护（畸形帧里长度字段可能极小导致海量子帧）
 * @returns 永远返回对象而不是 null：即使结构损坏也给出已解析出的子帧与原因，供上层标记 amsdu-anomaly
 */
export function parseAmsdu(msdu: Uint8Array, opts?: { maxSubframes?: number }): AmsduResult {
  const max = opts?.maxSubframes ?? 64;
  const subframes: AmsduSubframe[] = [];
  let p = 0;
  let problem: string | undefined;

  while (p < msdu.length) {
    // 剩余不足一个子帧头：可能是尾部填充（合法，最多 3 字节对齐填充），也可能是截断
    if (msdu.length - p < AMSDU_SUBFRAME_HEADER_LEN) {
      if (msdu.length - p > 3) problem = `尾部剩余 ${msdu.length - p} 字节不足以构成子帧头`;
      break;
    }
    const da = MAC_OF(msdu, p);
    const sa = MAC_OF(msdu, p + 6);
    const len = (msdu[p + 12] << 8) | msdu[p + 13];
    if (len === 0) {
      // 长度为 0 的子帧没有载荷，正常设备不会生成；继续读会陷入无限循环，直接判定损坏
      problem = `子帧 #${subframes.length + 1} 载荷长度为 0`;
      break;
    }
    const bodyStart = p + AMSDU_SUBFRAME_HEADER_LEN;
    if (bodyStart + len > msdu.length) {
      problem = `子帧 #${subframes.length + 1} 声明 ${len}B，但仅剩 ${msdu.length - bodyStart}B`;
      break;
    }
    const payload = msdu.subarray(bodyStart, bodyStart + len);
    subframes.push({ offset: p, da, sa, length: len, payload, ethertype: snapEthertypeOf(payload) });
    if (subframes.length >= max) {
      problem = `子帧数超过上限 ${max}`;
      p = bodyStart + len;
      break;
    }
    p = bodyStart + len;
  }

  const trailingBytes = Math.max(0, msdu.length - p);
  // 尾部 ≤3 字节属于正常的对齐填充；只要覆盖到末尾且没有结构错误就算合法
  const valid = !problem && trailingBytes <= 3 && subframes.length > 0;
  return { subframes, valid, problem: valid ? undefined : problem ?? '子帧链未覆盖全部字节', trailingBytes };
}

/** RFC 1042 LLC/SNAP 的 EtherType（DSAP/SSAP=AA、Ctrl=03、OUI=0 时取 +6..7） */
export function snapEthertypeOf(payload: Uint8Array): number | undefined {
  if (payload.length < 8) return undefined;
  if (payload[0] !== 0xaa || payload[1] !== 0xaa || payload[2] !== 0x03) return undefined;
  const oui = (payload[3] << 16) | (payload[4] << 8) | payload[5];
  if (oui !== 0) return undefined;
  return (payload[6] << 8) | payload[7];
}

/** 单个子帧的可读摘要（用于「A-MSDU 聚合 · 3 子帧」这类一行结论） */
export function summarizeSubframe(sf: AmsduSubframe): string {
  const et = sf.ethertype;
  if (et === 0x0800 && sf.payload.length >= 8 + 20) {
    const l3 = sf.payload.subarray(8);
    const sip = `${l3[12]}.${l3[13]}.${l3[14]}.${l3[15]}`;
    const dip = `${l3[16]}.${l3[17]}.${l3[18]}.${l3[19]}`;
    const proto = l3[9];
    if (proto === 6 && l3.length >= 40) {
      const sp = (l3[20] << 8) | l3[21];
      const dp = (l3[22] << 8) | l3[23];
      return `IPv4 TCP ${sip}:${sp} → ${dip}:${dp}`;
    }
    if (proto === 17 && l3.length >= 28) {
      const sp = (l3[20] << 8) | l3[21];
      const dp = (l3[22] << 8) | l3[23];
      return `IPv4 UDP ${sip}:${sp} → ${dip}:${dp}`;
    }
    return `IPv4 proto ${proto} ${sip} → ${dip}`;
  }
  if (et === 0x0806 && sf.payload.length >= 8 + 28) {
    const l3 = sf.payload.subarray(8);
    return `ARP who-has ${l3[24]}.${l3[25]}.${l3[26]}.${l3[27]} tell ${l3[14]}.${l3[15]}.${l3[16]}.${l3[17]}`;
  }
  if (et === 0x86dd) return `IPv6 · ${sf.length}B`;
  if (et === 0x888e) return `EAPOL · ${sf.length}B`;
  if (et !== undefined) return `EtherType 0x${et.toString(16).padStart(4, '0')} · ${sf.length}B`;
  return `非 SNAP 载荷 ${sf.length}B · ${sf.da} ← ${sf.sa}`;
}

/**
 * 整条 A-MSDU 的一行摘要：`3 子帧 · IPv4 TCP … | IPv4 UDP …`。
 * 结构损坏时把原因带上，UI/导出能直接看出「这是聚合帧解析失败」而不是「未知协议」。
 */
export function summarizeAmsdu(res: AmsduResult, maxItems = 4): string {
  if (!res.subframes.length) return `A-MSDU 解析失败：${res.problem ?? '无有效子帧'}`;
  const items = res.subframes.slice(0, maxItems).map(summarizeSubframe);
  const more = res.subframes.length > maxItems ? ` | +${res.subframes.length - maxItems} 子帧` : '';
  const flag = res.valid ? '' : `（结构异常：${res.problem}）`;
  return `A-MSDU ${res.subframes.length} 子帧 · ${items.join(' | ')}${more}${flag}`;
}

/**
 * 判断一段（已解密的）MSDU 是否真像 A-MSDU 子帧链。
 * 用于两条路径的互斥判定：链路层 QoS Present 位置位、以及「帧里声明了 A-MSDU 但明文解析出
 * 不存在的 EtherType」的补判。要求至少两个子帧，且每个子帧头的长度字段严丝合缝，
 * 避免把普通单 MSDU（其前 12 字节是 L3 内容）误判成聚合帧。
 */
export function looksLikeAmsdu(msdu: Uint8Array): boolean {
  if (msdu.length < AMSDU_SUBFRAME_HEADER_LEN * 2 + 2) return false;
  // 单 MSDU 通常从 LLC/SNAP 或 IPv4/IPv6 直接开始，不会恰好呈现两个合法子帧
  if (msdu[0] === 0xaa && msdu[1] === 0xaa) return false;
  const res = parseAmsdu(msdu, { maxSubframes: 4 });
  return res.valid && res.subframes.length >= 2;
}
