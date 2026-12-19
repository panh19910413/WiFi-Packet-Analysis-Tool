// ============ 无线安全体制识别：RSN / WPA IE → 加密体制、套件名称（纯函数，无内部依赖）============
import type { SecurityMode } from '@/types/pcap';

/** RSN/WPA IE 里出现的套件编号 → 可读名称。OUI 00-0F-AC（RSN）与 00-50-F2（WPA）共用编号空间。 */
const CIPHER_NAMES: Record<number, string> = {
  0: 'Use-Group',
  1: 'WEP-40',
  2: 'TKIP',
  4: 'CCMP',
  5: 'WEP-104',
  8: 'GCMP-256',
  9: 'GCMP-256',
  10: 'CCMP-256',
};

const AKM_NAMES: Record<number, string> = {
  1: '802.1X',
  2: 'PSK',
  3: 'FT-802.1X',
  4: 'FT-PSK',
  5: '802.1X-SHA256',
  6: 'PSK-SHA256',
  7: 'TPK',
  8: 'SAE',
  9: 'FT-SAE',
  11: '802.1X-SUITE-B-192',
  12: 'FILS-SHA256',
  13: 'FILS-SHA384',
  14: 'FT-FILS-SHA256',
  15: 'FT-FILS-SHA384',
  16: 'OWE',
  18: 'OWE',
  20: 'PSK-SHA384',
  24: 'SAE-EXT-KEY',
  25: 'SAE-EXT-KEY-256',
};

export function cipherName(suite: number): string {
  return CIPHER_NAMES[suite] ?? `Suite-${suite}`;
}

export function akmName(suite: number): string {
  return AKM_NAMES[suite] ?? `AKM-${suite}`;
}

/** 解析后的 RSN/WPA 能力集（parser 只负责从 IE 里抠出编号，语义在这里统一） */
export interface SecurityIe {
  ciphers: number[];
  akms: number[];
  /** 来源 IE：RSN(48) 还是 WPA 厂商私有(221 / 00:50:F2 type 1) */
  kind: 'rsn' | 'wpa';
}

/**
 * 由 IE 信息推导安全体制。
 * 判定顺序刻意固定：WEP 只能靠 privacy 位 + 「没有任何 RSN/WPA IE」推断，
 * 不能因为抓到 WEP 加密的数据帧就说明是 WEP——老 AP 的 WPA 组播也可能用 WEP 头。
 * @param ie 命中的 RSN/WPA IE（都没有则为 undefined）
 * @param privacy Capability Information 的 Privacy 位
 */
export function deriveSecurity(ie: SecurityIe | undefined, privacy: boolean): SecurityMode {
  if (!ie) return privacy ? 'wep' : 'open';
  if (ie.kind === 'wpa') return 'wpa';
  const hasSae = ie.akms.includes(8) || ie.akms.includes(9) || ie.akms.includes(24);
  const hasPsk = ie.akms.includes(2) || ie.akms.includes(4) || ie.akms.includes(6);
  const hasEnterprise = ie.akms.includes(1) || ie.akms.includes(3) || ie.akms.includes(5);
  const onlyOwe = ie.akms.length > 0 && ie.akms.every((a) => a === 16 || a === 18);
  if (onlyOwe) return 'owe';
  if (hasSae && (hasPsk || hasEnterprise)) return 'wpa2-wpa3';
  if (hasSae) return 'wpa3';
  return 'wpa2';
}

export const SECURITY_META: Record<SecurityMode, { label: string; color: string; tone: 'open' | 'weak' | 'ok' | 'strong' }> = {
  open: { label: '开放', color: '#f87171', tone: 'open' },
  wep: { label: 'WEP', color: '#fb923c', tone: 'weak' },
  wpa: { label: 'WPA', color: '#fbbf24', tone: 'weak' },
  'wpa2-wpa3': { label: 'WPA2/WPA3', color: '#34d399', tone: 'strong' },
  wpa2: { label: 'WPA2', color: '#38bdf8', tone: 'ok' },
  wpa3: { label: 'WPA3', color: '#a78bfa', tone: 'strong' },
  owe: { label: 'OWE', color: '#c4b5fd', tone: 'ok' },
  unknown: { label: '未知', color: '#94a3b8', tone: 'weak' },
};

/** IE 是否属于可判定加密体制的 RSN/WPA（供 parser 一遍扫描时收集） */
export function parseSecurityIe(id: number, body: Uint8Array): SecurityIe | null {
  if (id === 48) return parseSuiteList(body, 'rsn');
  if (id === 221 && body.length > 4 && body[0] === 0x00 && body[1] === 0x50 && body[2] === 0xf2 && body[3] === 1) {
    // WPA1 厂商私有 IE：OUI 00-50-F2 + type 1，套件布局与 RSN 完全一致
    return parseSuiteList(body.subarray(4), 'wpa');
  }
  return null;
}

/**
 * 逐段读 RSN 套件列表。
 * 匿名化抓包（Zenodo 上大量数据集会重写 MAC/SSID）常出现 length tag 与实际内容不符，
 * 这里每一步都做边界检查并返回已解析部分，绝不整段丢弃——上层会标 malformed 而不是丢帧。
 */
function parseSuiteList(b: Uint8Array, kind: 'rsn' | 'wpa'): SecurityIe | null {
  // version(2) + group cipher(4)
  if (b.length < 6) return null;
  let p = 2 + 4;
  const ciphers: number[] = [];
  const akms: number[] = [];
  const readSuites = (into: number[]): boolean => {
    if (p + 2 > b.length) return false;
    const n = (b[p] | (b[p + 1] << 8)) & 0xffff;
    p += 2;
    // 单条套件 4B，且总数不能超过剩余长度，否则就是损坏的长度标签
    if (n * 4 > b.length - p) return false;
    for (let i = 0; i < n; i++) into.push(b[p + i * 4 + 3]);
    p += n * 4;
    return true;
  };
  if (!readSuites(ciphers)) return { ciphers, akms, kind };
  readSuites(akms);
  return { ciphers, akms, kind };
}
