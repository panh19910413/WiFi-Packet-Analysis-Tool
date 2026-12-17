/** 展示格式化工具（纯函数，无 JSX） */

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 100 ? Math.round(value) : value.toFixed(value >= 10 ? 1 : 2)} ${units[unit]}`;
}

export function formatMac(mac: string): string {
  return mac ? mac.toUpperCase() : "—";
}

export function shortMac(mac: string): string {
  if (!mac || mac.length < 8) return mac || "—";
  return `${mac.slice(0, 8)}…${mac.slice(-5)}`;
}

export function formatTs(ts: number): string {
  if (!Number.isFinite(ts)) return "—";
  const date = new Date(ts * 1000);
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const ss = String(date.getSeconds()).padStart(2, "0");
  const ms = String(date.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatRelative(ts: number, base: number): string {
  const diff = ts - base;
  return `+${diff.toFixed(6)}s`;
}

export function formatNumber(n: number): string {
  return Number.isFinite(n) ? n.toLocaleString("zh-CN") : "—";
}

export function formatPercent(ratio: number, digits = 1): string {
  return `${(Math.max(0, Math.min(1, ratio)) * 100).toFixed(digits)}%`;
}

export interface HexRow {
  offset: string;
  hex: string;
  ascii: string;
}

export function hexDump(bytes: Uint8Array | null | undefined, maxBytes = 1024): HexRow[] {
  if (!bytes || bytes.length === 0) return [];
  const limit = Math.min(bytes.length, maxBytes);
  const rows: HexRow[] = [];
  for (let offset = 0; offset < limit; offset += 16) {
    const slice = bytes.subarray(offset, Math.min(offset + 16, limit));
    const hex = Array.from(slice)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    let ascii = "";
    for (const b of slice) ascii += b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
    rows.push({ offset: offset.toString(16).padStart(6, "0"), hex, ascii });
  }
  return rows;
}

export function asciiPreview(bytes: Uint8Array | null | undefined, max = 96): string {
  if (!bytes || bytes.length === 0) return "";
  let out = "";
  for (const b of bytes.subarray(0, max)) {
    if (b === 10 || b === 13) out += " ";
    else out += b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
  }
  return out.trim();
}

export function tcpFlagLabels(info: { syn: boolean; ackFlag: boolean; fin: boolean; rst: boolean; psh: boolean }): string {
  const flags: string[] = [];
  if (info.syn) flags.push("SYN");
  if (info.ackFlag) flags.push("ACK");
  if (info.fin) flags.push("FIN");
  if (info.rst) flags.push("RST");
  if (info.psh) flags.push("PSH");
  return flags.length ? flags.join("·") : "—";
}

export function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}
