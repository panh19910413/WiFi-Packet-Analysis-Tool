// ============ 邻区竞争面板 ============
// 真实工况下多 STA-单 AP 的网络从来不是独占信道：同一覆盖区里其他 AP 同时在发，
// 空口时间被分走一部分，自身利用率偏低也可能已经卡顿。这一块把「谁在跟我抢」量化出来。
import { RadioTower, Info } from 'lucide-react';
import type { ApUtilization } from '@/types/pcap';

const MAC_SHORT = (m: string) => m.split(':').slice(-3).join(':');

export function NeighborInterference({ u }: { u: ApUtilization }) {
  const nb = u.neighbors ?? [];
  if (!nb.length) return null;
  const co = nb.filter((n) => n.kind === 'co-channel').length;
  const foreign = u.interferencePct ?? 0;
  const self = u.airtimeUtilPct;
  const selfShare = u.selfSharePct ?? 100;
  const maxMs = Math.max(1, ...nb.map((n) => n.airtimeMs));

  return (
    <div className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/[0.06] p-2.5 text-[10.5px]">
      <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 font-semibold text-foreground/90">
        <RadioTower size={11} className="text-amber-400" />
        邻区竞争
        <span className="rounded bg-amber-500/15 px-1 py-px font-hex text-[9.5px] text-amber-300 ring-1 ring-amber-500/30">
          同信道 {co} · 重叠 {nb.length}
        </span>
        <span className="ml-auto font-hex font-normal text-muted-foreground">
          本 AP <b className="text-foreground">{self}%</b> · 邻区可见 <b className="text-amber-300">{foreign}%</b>
        </span>
      </div>

      {/* 介质竞争份额：本 AP 与可见邻区合计的实际占用，回答「这块空口是谁在用」 */}
      <div
        className="flex h-1.5 w-full overflow-hidden rounded-full bg-background/70"
        title={`介质竞争份额：本 AP ${selfShare}% / 可见邻区 ${Math.max(0, Math.round((100 - selfShare) * 10) / 10)}%`}
      >
        <div className="h-full bg-sky-400/80" style={{ width: `${selfShare}%` }} />
        <div className="h-full bg-amber-400/80" style={{ width: `${Math.max(0, 100 - selfShare)}%` }} />
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2.5 text-[9.5px] text-muted-foreground">
        <span className="inline-flex items-center gap-1"><i className="size-1.5 rounded-full bg-sky-400" />本 AP 份额 {selfShare}%</span>
        <span className="inline-flex items-center gap-1"><i className="size-1.5 rounded-full bg-amber-400" />邻区份额 {Math.max(0, Math.round((100 - selfShare) * 10) / 10)}%</span>
      </div>

      <div className="mt-1.5 space-y-1">
        {nb.map((n) => (
          <div key={n.bssid} className="flex items-center gap-2">
            <span className="w-[112px] shrink-0 truncate font-hex text-[10px] text-foreground/85 select-text" title={`${n.bssid}${n.ssid ? ` · ${n.ssid}` : ''}`}>
              {n.ssid || MAC_SHORT(n.bssid)}
            </span>
            <span className={`shrink-0 rounded px-1 font-mono text-[9px] ring-1 ${n.kind === 'co-channel' ? 'text-red-300 ring-red-500/40 bg-red-500/10' : 'text-amber-300 ring-amber-500/40 bg-amber-500/10'}`}>
              {n.kind === 'co-channel' ? '同信道' : `重叠${n.overlapPct}%`}
            </span>
            <span className="w-[62px] shrink-0 font-hex text-[9.5px] text-muted-foreground">ch{n.channel ?? '?'}</span>
            <div className="h-1 flex-1 overflow-hidden rounded-full bg-background/70" title={`${n.airtimeMs}ms · ${n.frames} 帧`}>
              <div className="h-full rounded-full bg-amber-400/70" style={{ width: `${(n.airtimeMs / maxMs) * 100}%` }} />
            </div>
            <span className="w-[104px] shrink-0 text-right font-hex text-[9.5px] text-muted-foreground">
              {n.airtimeMs}ms · {n.sharePct}%
              {n.signalDbm !== undefined && <span className={n.signalDbm > -60 ? ' text-amber-300' : ''}> {n.signalDbm}dBm</span>}
            </span>
          </div>
        ))}
      </div>

      <p className="mt-1.5 flex items-start gap-1 leading-relaxed text-muted-foreground/80">
        <Info size={9} className="mt-[2px] shrink-0" />
        <span>
          仅统计本机网卡能抓到的邻区帧，是<b className="mx-0.5 text-foreground/70">下界</b>：真实干扰还会更多。
          邻区份额越高，自身即便显示「未满」也可能已经排队重传，排查时需把两块占用合起来看。
        </span>
      </p>
    </div>
  );
}
