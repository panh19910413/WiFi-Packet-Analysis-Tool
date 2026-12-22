// ============ 帧原始数据悬停速览卡 ============
// 排障现场要回答的是「STA 到底发了什么包才触发这次重传/卡顿」，原先必须先点进协议解码
// 面板才能看到帧内容，来回切换成本高。这里让任意帧号元素悬停即浮出该帧的原始 pcap 摘要：
// 元信息（时间戳/长度/linktype）→ Radiotap 字段 → 802.11 头字段 → payload hex 预览。
// 定位沿用 TimeSequenceView 已有的 hover 范式（容器内 absolute + pointer-events-none +
// 限幅翻转），不引入 Radix 浮层，避免 portal 与滚动容器错位。
import { useEffect, useId, useState, useSyncExternalStore } from 'react';
import { useAnalysis } from '@/lib/analysis-store';
import { useFrameBytes } from '@/hooks/useFrameBytes';
import { dot11Start } from '@/lib/pcap-parser';
import { hexPreview } from '@/lib/hexdump';
import { peekActiveId, releasePeek, requestPeek, subscribePeek } from '@/lib/hover-peek';
import type { PcapFrame } from '@/types/pcap';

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

/** 802.11 帧类型/子类型的中文口径，与管理帧 subtype 表一致 */
function frameKind(f: PcapFrame): string {
  if (f.fcType === undefined) return '未知帧型';
  if (f.fcType === 2) return f.qosTid !== undefined ? `QoS Data · TID${f.qosTid}` : 'Data';
  if (f.fcType === 0) {
    const names = ['AssocReq', 'AssocResp', 'ReassocReq', 'ReassocResp', 'ProbeReq', 'ProbeResp',
      '', '', '', '', '', 'Auth', 'Deauth', 'Disassoc'];
    return `管理 · ${f.subtype !== undefined ? (names[f.subtype] ?? `subtype${f.subtype}`) : '?'}`;
  }
  if (f.fcType === 1) return `控制 · subtype${f.subtype ?? '?'}`;
  return `类型${f.fcType}`;
}

function DirTag({ dir }: { dir?: PcapFrame['dir'] }) {
  if (dir === 'ul') return <span className="text-emerald-400">↑上行</span>;
  if (dir === 'dl') return <span className="text-sky-400">↓下行</span>;
  if (dir === 'ds') return <span className="text-violet-400">↔分布式</span>;
  return <span className="text-muted-foreground">—</span>;
}

/** 一行「标签: 值」，值为空时整行不渲染，避免出现一堆「—」噪声 */
function Row({ k, children }: { k: string; children?: React.ReactNode }) {
  if (!children) return null;
  return (
    <div className="flex gap-1.5 leading-snug">
      <span className="w-[52px] shrink-0 text-muted-foreground/70">{k}</span>
      <span className="min-w-0 flex-1 break-all font-hex text-foreground/90">{children}</span>
    </div>
  );
}

function PeekBody({ f, bytes, loading, missing }: {
  f: PcapFrame | undefined;
  bytes: Uint8Array | null;
  loading: boolean;
  missing: boolean;
}) {
  if (missing) {
    return (
      <p className="text-[10px] leading-snug text-amber-400/85">
        帧 #{f?.index ?? '?'} 不在当前索引范围（超大抓包仅索引了部分帧），无法回读原始字节。
      </p>
    );
  }
  if (!f) {
    return <p className="text-[10px] text-muted-foreground">未找到该帧。</p>;
  }
  // 802.11 头在整帧中的起点：Radiotap/Prism 头长度不同，不能写死偏移
  const d11 = bytes ? dot11Start(bytes, f.linktype) : -1;
  return (
    <>
      <Row k="元信息">
        {fmtClock(f.tsMs)} · {f.capturedLen}/{f.originalLen}B · #{f.index}
      </Row>
      <Row k="链路层">
        {LINKTYPE_LABEL[f.linktype] ?? `linktype ${f.linktype}`}
        {d11 > 0 && bytes ? `（头 ${d11}B）` : ''}
        {bytes ? ` · 已取 ${bytes.length}B` : ''}
      </Row>
      <Row k="空口">
        {[
          f.channel !== undefined ? `ch${f.channel}` : '',
          f.channelFreqMHz ? `${f.channelFreqMHz}MHz` : '',
          f.chanWidthMHz ? `${f.chanWidthMHz}MHz宽` : '',
          f.signalDbmHint !== undefined ? `${f.signalDbmHint}dBm` : '',
          f.noiseDbm !== undefined ? `噪${f.noiseDbm}dBm` : '',
          f.rateKbps ? `${f.rateKbps}kbps` : '',
          f.ampdu ? 'A-MPDU聚合' : '',
          f.fcsError ? 'FCS错误' : '',
        ].filter(Boolean).join(' · ') || null}
      </Row>
      <Row k="帧型">
        {frameKind(f)} · <DirTag dir={f.dir} />
        {f.retry ? <span className="ml-1 text-red-400">retry=1</span> : null}
        {f.moreFrags ? <span className="ml-1 text-amber-400">M=1分片</span> : null}
      </Row>
      <Row k="地址">
        {f.addr2 ? `${f.addr2.slice(-8)}` : '—'}
        {' → '}
        {f.addr1 ? f.addr1.slice(-8) : '—'}
        {f.addr3 && f.addr3 !== f.addr2 ? ` · BSSID ${f.addr3.slice(-8)}` : ''}
      </Row>
      <Row k="序号">
        {f.seq !== undefined ? `seq ${f.seq}${f.moreFrags ? '（分片续）' : ''}` : null}
      </Row>
      {f.serviceHint && <Row k="承载">{f.serviceHint}</Row>}
      {f.ssid && <Row k="SSID">{f.ssid}</Row>}
      <div className="mt-1 border-t border-border/40 pt-1">
        <p className="mb-0.5 text-[9px] text-muted-foreground/70">
          原始字节{bytes && d11 >= 0 ? `（payload 起于第 ${d11} 字节）` : ''}
        </p>
        {loading ? (
          <p className="font-hex text-[10px] text-muted-foreground">正在从磁盘读取帧数据…</p>
        ) : bytes ? (
          <p className="font-hex break-all text-[9.5px] leading-relaxed text-foreground/85">
            {hexPreview(bytes, 48)}
          </p>
        ) : (
          <p className="text-[10px] text-amber-400/85">原始字节读取失败（源文件可能已释放或换会话）。</p>
        )}
      </div>
      <p className="mt-1 text-[9px] text-muted-foreground/60">点击帧号 = 跳到协议解码看完整解码</p>
    </>
  );
}

/** 真正取字节的内层组件：只有 peek 指向某帧时才挂载，避免常驻监听开销 */
function PeekContent({ index }: { index: number }) {
  const { state } = useAnalysis();
  const { status, bytes } = useFrameBytes(index);
  const f = state.byIdx.get(index);
  return (
    <PeekBody
      f={f}
      bytes={bytes}
      loading={status === 'loading'}
      missing={status === 'unavailable' && !bytes}
    />
  );
}

export interface FramePeekProps {
  /** 被包裹的可悬停元素（帧号芯片 / 段块 / 证据行） */
  children: React.ReactNode;
  /** 目标帧号；undefined 时退化为纯 children，不挂任何监听 */
  index?: number;
  /** 关闭原生 title，避免和速览卡叠出两层提示 */
  className?: string;
}

/**
 * 用法：<FramePeek index={24019}><button>#24019 起</button></FramePeek>
 * 悬停 150ms 后在元素旁浮出该帧原始数据；快速划过不会触发（延迟 + 移出即清定时器）。
 * 显示权由 lib/hover-peek 统一仲裁：同一时刻只允许一张速览卡存活，避免多卡叠压成「重影」。
 */
export function FramePeek({ children, index, className }: FramePeekProps) {
  const reactId = useId();
  const peekId = `peek-${reactId}`;
  const [side, setSide] = useState<'right' | 'left'>('right');
  // 只在「自己拿到显示权」时才渲染浮层，不再各自持有一份 show
  const show = useSyncExternalStore(subscribePeek, peekActiveId, peekActiveId);

  // 卸载时撤掉自己排队中/已打开的卡，避免宿主卡片被移除后浮层残留在 DOM 里
  useEffect(() => {
    if (index === undefined) return;
    return () => releasePeek(peekId);
  }, [peekId, index]);

  if (index === undefined) return <>{children}</>;

  const enter = (ev: React.MouseEvent) => {
    const host = ev.currentTarget as HTMLElement;
    const rect = host.getBoundingClientRect();
    // 右侧放不下（贴近视口右缘）就翻到左侧，避免卡片被裁
    setSide(rect.right + 300 > window.innerWidth ? 'left' : 'right');
    requestPeek(peekId);
  };
  const leave = () => releasePeek(peekId);

  return (
    <span
      className={`relative inline-flex ${className ?? ''}`}
      onMouseEnter={enter}
      onMouseLeave={leave}
    >
      {children}
      {show && (
        <span
          role="tooltip"
          className={`pointer-events-none absolute top-full z-40 mt-1 block w-[280px] rounded-md border border-border/70 bg-popover/97 p-2 text-[10px] shadow-xl backdrop-blur-sm ${
            side === 'right' ? 'left-0' : 'right-0'
          }`}
        >
          <PeekContent index={index} />
        </span>
      )}
    </span>
  );
}
