// ============ WPA2 密钥本地持久化：localStorage 存储 + 掩码显示开关 ============
// 仅存本机（数据不出浏览器）；默认开启持久化，可在面板内关闭或一键清除。

const LS_KEYS = 'packetscope-keys';
const LS_MASK = 'packetscope-keys-masked';

export interface StoredKey {
  kind: 'passphrase' | 'pmk';
  ssid?: string;
  value: string;
}

export function loadStoredKeys(): StoredKey[] {
  try {
    const raw = localStorage.getItem(LS_KEYS);
    if (!raw) return [];
    const arr = JSON.parse(raw) as StoredKey[];
    return Array.isArray(arr) ? arr.filter((k) => k && typeof k.value === 'string') : [];
  } catch (e) {
    console.warn('[key-store] 读取已存密钥失败', e);
    return [];
  }
}

export function saveStoredKeys(keys: StoredKey[]): void {
  try {
    if (keys.length) localStorage.setItem(LS_KEYS, JSON.stringify(keys));
    else localStorage.removeItem(LS_KEYS);
    console.info('[key-store] 已持久化密钥', keys.length, '条');
  } catch (e) {
    console.warn('[key-store] 持久化失败', e);
  }
}

export function clearStoredKeys(): void {
  localStorage.removeItem(LS_KEYS);
  console.info('[key-store] 已清除全部持久化密钥');
}

export function isMasked(): boolean {
  return localStorage.getItem(LS_MASK) !== '0';
}

export function setMasked(v: boolean): void {
  localStorage.setItem(LS_MASK, v ? '1' : '0');
}
