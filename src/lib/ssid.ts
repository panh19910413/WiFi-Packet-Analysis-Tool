// ============ SSID 解码：隐藏网络识别 + 编码回退 ============
// 实测问题：SSID 直接 new TextDecoder().decode() 硬解，两类输入都会显示成一串「□」：
//   1) 隐藏网络的 SSID IE —— 长度 0，或填满 0x00（实测 17 个 0x00），解出来是 17 个 NUL；
//   2) 中文 SSID —— 不少 AP 用 GBK 写 IE，按 UTF-8 解全是替换符。
// 口径：
//   · 长度 0 或去掉尾部 NUL 后一个字节不剩 → 隐藏网络（hidden=true，不给 ssid）
//   · 依次尝试 UTF-8（严格）→ GB18030（严格）→ windows-1252（不抛错），取第一个可读结果
//   · 都不可读时给出 \xNN 转义形式，至少不会是一串方块

export interface SsidDecoded {
  /** 可读 SSID；隐藏网络时为 undefined */
  ssid?: string;
  /** 是否判定为隐藏网络（SSID IE 长度 0 或全 NUL 填充） */
  hidden: boolean;
}

/** 剔除 NUL 与不可见控制字符，保留可正常显示的文本 */
function sanitize(s: string): string {
  return s
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
    .replace(/\s+$/, '')
    .trim();
}

/** 兜底：把不可解字节转成 \xNN，避免把二进制当文本渲染成方块 */
function escapeBytes(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) {
    out += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, '0')}`;
  }
  return out;
}

export function decodeSsid(raw: Uint8Array): SsidDecoded {
  if (!raw.length) return { hidden: true };

  // 去掉尾部 NUL 填充（部分实现会把 IE 补到固定长度）
  let end = raw.length;
  while (end > 0 && raw[end - 1] === 0) end--;
  if (end === 0) return { hidden: true };

  const bytes = raw.subarray(0, end);
  // 含 C0/DEL 控制字节的 SSID 不是文字（实测有设备把随机字节写进 IE）：
  // 单字节编码会把 0xFE 解成「þ」、0x01/0x02 被 sanitize 静默删掉，得到半截乱码；
  // 这种情况直接给 \xNN 转义，至少逐字节可核对。
  if (bytes.some((b) => b < 0x20 || b === 0x7f)) {
    if (import.meta.env.DEV) console.log(`[ssid] SSID 含控制字节，转义显示：${escapeBytes(bytes)}`);
    return { ssid: escapeBytes(bytes), hidden: false };
  }
  // 严格解码：UTF-8 不接受非法序列，GBK 编码的中文会在这里被拒并落到下一档
  for (const enc of ['utf-8', 'gb18030']) {
    try {
      const text = sanitize(new TextDecoder(enc, { fatal: true }).decode(bytes));
      if (text) {
        if (import.meta.env.DEV) console.log(`[ssid] SSID 解码命中 ${enc}：${text}`);
        return { ssid: text, hidden: false };
      }
    } catch {
      // 换下一种编码
    }
  }
  // 单字节编码兜底：128 个码位永远不会抛错，能保住拉丁字母 SSID
  const latin = sanitize(new TextDecoder('windows-1252').decode(bytes));
  if (latin) return { ssid: latin, hidden: false };
  return { ssid: escapeBytes(bytes), hidden: false };
}

/** SSID 展示文本：隐藏网络/未取到时的统一口径，避免各组件各写一套 */
export function ssidLabel(ssid: string | undefined, hidden: boolean | undefined, fallback = '未知 SSID'): string {
  if (ssid) return ssid;
  return hidden ? '隐藏 SSID' : fallback;
}
