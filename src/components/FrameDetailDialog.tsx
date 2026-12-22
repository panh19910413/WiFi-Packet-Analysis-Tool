// ============ 单帧详情放大视图：协议树 + 头部字段明细 + 全量 hex dump ============
// 上下文帧窗口右栏宽度有限，协议树只能看几行、hex 完全看不到。人工复核 STA 发了什么包
// 需要一屏看全，所以提供放大弹窗：元信息条 / 原始帧与解密明文页签 / 逐层协议链 /
// 字段明细表 / 带偏移与 ASCII 侧栏的全量 hex dump。
import { useMemo, useState } from 'react';
import { Lock, LockOpen, PackageOpen } from 'lucide-react';
import {
  Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { useAnalysis, frameReader, frameReaderMulti, anomalyById } from '@/lib/analysis-store';
import { useFrameBytes } from '@/hooks/useFrameBytes';
import { ensureDissect } from '@/lib/dissect';
import { dot11Start } from '@/lib/pcap-parser';
import { bytesToHexDump, fmtOffset } from '@/lib/hexdump';
import { FRAME_STATUS_META, type FrameStatus, type PcapFrame } from '@/types/pcap';
import { StatusBadge } from './StatusBadge';

const LINKTYPE_LABEL: Record<number, string> = {
  0: 'DLT_NULL',
  1: 'Ethernet II',
  105: 'IEEE802_11_RADIO_AVS',
  119: 'Prism(Radiotap)',
  127: 'Radiotap',
  147: 'Prism',
};

function fmtClock(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function headRows(f: PcapFrame): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  out.push(['帧序号', `#${f.index}`]);
  out.push(['到达时间', fmtClock(f.tsMs)]);
  out.push(['捕获/线长', `${f.capturedLen} / ${f.originalLen} 字节`]);
  out.push(['链路类型', LINKTYPE_LABEL[f.linktype] ?? `linktype ${f.linktype}`]);
  out.push(['文件偏移', `0x${f.offset.toString(16).toUpperCase()}`]);
  if (f.sourceFileId) out.push(['来源文件', f.sourceFileId]);
  // Radiotap 侧
  if (f.channel !== undefined) out.push(['信道', `ch${f.channel}${f.channelFreqMHz ? ` (${f.channelFreqMHz} MHz)` : ''}`]);
  if (f.chanWidthMHz) out.push(['带宽', `${f.chanWidthMHz} MHz`]);
  if (f.signalDbmHint !== undefined) out.push(['信号', `${f.signalDbmHint} dBm`]);
  if (f.noiseDbm !== undefined) out.push(['噪声底', `${f.noiseDbm} dBm`]);
  if (f.rateKbps) out.push(['空口速率', `${f.rateKbps} kbps`]);
  if (f.ampdu) out.push(['A-MPDU', '本帧属于聚合帧']);
  if (f.fcsError) out.push(['FCS', '校验错误']);
  // 802.11 头侧
  if (f.fcType !== undefined) out.push(['帧类型', f.fcType === 2 ? 'Data' : f.fcType === 0 ? 'Management' : f.fcType === 1 ? 'Control' : `type ${f.fcType}`]);
  if (f.subtype !== undefined) out.push(['子类型', String(f.subtype)]);
  out.push(['方向', f.dir === 'ul' ? '上行 STA→AP' : f.dir === 'dl' ? '下行 AP→STA' : f.dir === 'ds' ? '分布式' : '未定']);
  if (f.addr1) out.push(['Addr1 (RA)', f.addr1]);
  if (f.addr2) out.push(['Addr2 (TA)', f.addr2]);
  if (f.addr3) out.push(['Addr3', f.addr3]);
  if (f.addr4) out.push(['Addr4', f.addr4]);
  out.push(['Retry 位', f.retry ? '1（重传帧）' : '0']);
  if (f.moreFrags) out.push(['More Fragments', '1（后续还有分片）']);
  if (f.seq !== undefined) out.push(['序列号', String(f.seq)]);
  if (f.qosTid !== undefined) out.push(['QoS TID', String(f.qosTid)]);
  if (f.ssid) out.push(['SSID', f.ssid]);
  if (f.serviceHint) out.push(['承载服务', f.serviceHint]);
  return out;
}

function HexBlock({ bytes, label }: { bytes: Uint8Array | null; label: string }) {
  const dump = useMemo(() => bytesToHexDump(bytes), [bytes]);
  if (!bytes || !dump.rows.length) {
    return (
      <p className="flex items-center gap-1.5 py-3 text-[11px] text-muted-foreground">
        <PackageOpen size={13} /> {label}不可用（源文件已释放或该帧未入索引）
      </p>
    );
  }
  return (
    <div>
      <p className="mb-1 text-[10px] text-muted-foreground">
        {label} · 共 {dump.total} 字节{dump.truncated > 0 ? `（已截断 ${dump.truncated} 字节）` : ''}
      </p>
      <div className="thin-scroll max-h-[42vh] overflow-auto rounded border border-border/50 bg-background/70 p-2">
        <table className="border-collapse font-hex text-[10.5px] leading-relaxed">
          <tbody>
            {dump.rows.map((r) => (
              <tr key={r.offset}>
                <td className="pr-3 align-top text-muted-foreground/70">{fmtOffset(r.offset)}</td>
                <td className="whitespace-pre pr-4 align-top text-foreground/90">{r.hex}</td>
                <td className="whitespace-pre align-top text-emerald-400/80">|{r.ascii}|</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function FrameDetailDialog({
  open, onOpenChange, frame,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  frame: PcapFrame | null;
}) {
  const { state } = useAnalysis();
  const idx = open && frame ? frame.index : null;
  const { status, bytes } = useFrameBytes(idx);
  const [tab, setTab] = useState<'raw' | 'plain'>('raw');

  // 协议树：内存同步解码；流式会话用刚读到的字节现解（ensureDissect 会缓存到帧对象）
  const dissect = useMemo(() => {
    if (!frame) return null;
    if (frame.dissect) return frame.dissect;
    if (bytes) return ensureDissect(frame, () => bytes);
    if (state.source || state.sourceFiles.length) {
      const read = state.sourceFiles.length ? frameReaderMulti(state.sourceFiles) : frameReader(state.source);
      return ensureDissect(frame, read);
    }
    return null;
  }, [frame, bytes, state.source, state.sourceFiles]);

  // 命中过解密的帧，允许切到明文视图对照（明文 MSDU 已由 CCMP 流程写回 decrypted 标记）
  const canPlain = !!frame?.decrypted;
  const activeAnomaly = anomalyById(state.summary?.anomalies ?? [], state.selectedAnomalyId);
  const meta = frame?.status[0] ? FRAME_STATUS_META[frame.status[0] as FrameStatus] : undefined;
  const d11 = bytes ? dot11Start(bytes, frame?.linktype ?? 127) : -1;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-4xl">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2 text-[14px]">
            帧 #{frame?.index ?? '—'} 原始数据
            {meta && <span className="rounded px-1.5 py-px text-[10px]" style={{ color: meta.color, background: meta.bg }}>{meta.label}</span>}
            {frame?.status.slice(1).map((st) => <StatusBadge key={st} status={st as FrameStatus} />)}
            {activeAnomaly && (
              <span className="ml-auto font-hex text-[10px] font-normal text-muted-foreground">
                异常点 {activeAnomaly.id} · 中心帧 #{activeAnomaly.frameIndex}
              </span>
            )}
          </DialogTitle>
          <DialogDescription className="text-[11px]">
            逐层协议树、802.11/Radiotap 头部字段明细与原始 pcap 字节，用于人工核对 STA 实际发送的内容。
          </DialogDescription>
        </DialogHeader>

        {!frame ? (
          <p className="py-6 text-center text-[12px] text-muted-foreground">未选择帧。</p>
        ) : (
          <div className="grid min-h-0 gap-3 lg:grid-cols-2">
            {/* 左：头部字段明细 */}
            <div className="min-w-0">
              <p className="mb-1 text-[10.5px] font-semibold tracking-wide text-muted-foreground">头部字段明细</p>
              <div className="thin-scroll max-h-[46vh] overflow-y-auto rounded border border-border/50">
                <table className="w-full border-collapse text-[11px]">
                  <tbody>
                    {headRows(frame).map(([k, v]) => (
                      <tr key={k} className="border-b border-border/25 last:border-0">
                        <td className="w-[104px] shrink-0 whitespace-nowrap px-2 py-1 align-top text-muted-foreground">{k}</td>
                        <td className="break-all px-2 py-1 align-top font-hex text-foreground/90">{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {dissect && (
                <div className="mt-2">
                  <p className="mb-1 text-[10.5px] font-semibold tracking-wide text-muted-foreground">协议分层</p>
                  <div className="flex flex-wrap items-center gap-1">
                    {dissect.layers.map((l, i) => (
                      <span key={i} className="flex items-center gap-1">
                        {i > 0 && <span className="text-[9px] text-muted-foreground/60">›</span>}
                        <span className="rounded bg-secondary/70 px-1.5 py-px text-[10px] font-medium text-foreground/85">{l}</span>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* 右：协议字段 + hex dump */}
            <div className="min-w-0">
              {canPlain && (
                <div className="mb-1.5 flex items-center gap-1">
                  <button
                    onClick={() => setTab('raw')}
                    className={`flex items-center gap-1 rounded px-2 py-0.5 text-[10.5px] transition-colors ${tab === 'raw' ? 'bg-primary/20 text-primary ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-accent'}`}
                  >
                    <Lock size={10} /> 原始空口帧
                  </button>
                  <button
                    onClick={() => setTab('plain')}
                    className={`flex items-center gap-1 rounded px-2 py-0.5 text-[10.5px] transition-colors ${tab === 'plain' ? 'bg-emerald-500/20 text-emerald-400 ring-1 ring-emerald-500/40' : 'text-muted-foreground hover:bg-accent'}`}
                  >
                    <LockOpen size={10} /> 解密明文
                  </button>
                </div>
              )}

              {dissect && (
                <div className="mb-2">
                  <p className="mb-1 text-[10.5px] font-semibold tracking-wide text-muted-foreground">
                    逐层字段（{dissect.fields.length} 项）
                  </p>
                  <div className="thin-scroll max-h-[24vh] overflow-y-auto rounded border border-border/50">
                    <table className="w-full border-collapse text-[10.5px]">
                      <tbody>
                        {dissect.fields.map((fd, i) => (
                          <tr key={i} className="border-b border-border/25 last:border-0">
                            <td className="w-[130px] shrink-0 whitespace-nowrap px-2 py-0.5 align-top text-muted-foreground">{fd.name}</td>
                            <td className="break-all px-2 py-0.5 align-top font-hex text-foreground/90">{fd.value}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {status === 'loading' ? (
                <p className="py-4 text-center text-[11px] text-muted-foreground">正在从磁盘读取该帧原始字节…</p>
              ) : tab === 'raw' || !canPlain ? (
                <HexBlock bytes={bytes} label={`原始字节${d11 > 0 ? `（802.11 头起于第 ${d11} 字节）` : ''}`} />
              ) : (
                <p className="rounded border border-border/50 bg-background/60 px-2 py-3 text-[10.5px] leading-relaxed text-muted-foreground">
                  该帧已完成 CCMP 解密，明文 MSDU 可在上方「协议解码」区与左侧流列表查看；此处 hex 仍展示空口原始帧以便与抓包文件逐字节对照。
                </p>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
