// ============ 原始 pcap 帧字节的 hex dump 输出 ============
// 人工排障时需要把界面上的结论和 Wireshark 里的字节逐行对照，所以这里按
// Wireshark 的口径输出：8 位十六进制偏移 + 16 字节/行（中间空半列）+ ASCII 侧栏，
// 不可打印字符统一用「.」表示。纯函数、无副作用，供 FramePeekCard / FrameDetailDialog 共用。

export interface HexDumpOptions {
  /** 最多输出多少字节，超出截断并在末尾标注剩余量；不传则全量输出 */
  maxBytes?: number;
  /** 每行字节数，默认 16 */
  rowBytes?: number;
}

export interface HexDumpRow {
  /** 该行首字节的绝对偏移（十进制，渲染时自行转 8 位 hex） */
  offset: number;
  /** 大写字节串，行间以空格分隔 */
  hex: string;
  /** ASCII 侧栏，不可打印字符为「.」 */
  ascii: string;
}

export interface HexDumpResult {
  rows: HexDumpRow[];
  /** 捕获到的总字节数 */
  total: number;
  /** 因 maxBytes 被截断的字节数（0 表示未截断） */
  truncated: number;
}

/** 单字节 → 两位大写十六进制 */
function hex2(b: number): string {
  return b.toString(16).toUpperCase().padStart(2, '0');
}

/** 可打印 ASCII 区间（0x20–0x7e）原样保留，其余以「.」占位 */
function printable(b: number): string {
  return b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
}

export function bytesToHexDump(bytes: Uint8Array | null, opts: HexDumpOptions = {}): HexDumpResult {
  const rowBytes = opts.rowBytes && opts.rowBytes > 0 ? opts.rowBytes : 16;
  if (!bytes || bytes.length === 0) return { rows: [], total: 0, truncated: 0 };
  const limit = opts.maxBytes && opts.maxBytes > 0 ? Math.min(opts.maxBytes, bytes.length) : bytes.length;
  const rows: HexDumpRow[] = [];
  for (let off = 0; off < limit; off += rowBytes) {
    const end = Math.min(off + rowBytes, limit);
    // 半列分隔只在长行有意义：短行（如 rowBytes=2）再插空会破坏对齐
    const half = rowBytes >= 8 ? Math.floor(rowBytes / 2) : 0;
    let hex = '';
    let ascii = '';
    for (let i = off; i < end; i++) {
      // 前半列与后半列之间留一个额外空格，长行更易对齐阅读
      if (i > off) hex += half > 0 && (i - off) % half === 0 ? '  ' : ' ';
      hex += hex2(bytes[i]);
      ascii += printable(bytes[i]);
    }
    rows.push({ offset: off, hex, ascii });
  }
  return { rows, total: bytes.length, truncated: bytes.length - limit };
}

/** 紧凑预览：只取前 n 字节，空格分隔，超出加省略号（悬停速览卡用） */
export function hexPreview(bytes: Uint8Array | null, n = 48): string {
  if (!bytes || bytes.length === 0) return '';
  const take = Math.min(n, bytes.length);
  let out = '';
  for (let i = 0; i < take; i++) out += (i ? ' ' : '') + hex2(bytes[i]);
  return bytes.length > take ? `${out} …` : out;
}

/** 偏移 → 8 位十六进制字符串 */
export function fmtOffset(off: number): string {
  return off.toString(16).toUpperCase().padStart(8, '0');
}
