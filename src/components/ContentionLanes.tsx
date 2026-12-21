// ============ 抢占段 / 重传点 / 接力交接轨道 ============
// 定位：时序分布视图与事件卡都要回答「这一次是谁在抢、抢了多久、什么时候松手、谁接上」。
// 段块 = 一段连续他方占用；竖线 = 目标流的重传点；段右端 = 释放时刻；箭头 = 接力交接。
// 所有元素都来自 ContentionNarrative（只用窗口内真实采到的帧），没有数据就显示「未发现」。
import type {
  ContentionHandoff, ContentionReleaseEvidence, ContentionRetransmit, ContentionSegment,
} from '@/types/pcap';

/** 释放依据的中文说明：界面上不能只给一个时间点，必须说清凭什么判定为「释放」 */
const RELEASE_LABEL: Record<ContentionReleaseEvidence, string> = {
  'target-resumed': '目标流恢复发送',
  'busy-ended': '抢占方停发',
  'not-released': '窗口结束仍未释放',
  unknown: '不可判定',
};

const KIND_LABEL: Record<ContentionSegment['party']['kind'], string> = {
  'peer-bss': '邻区 BSS',
  'same-bss-other-sta': '同 AP 其他 STA',
};

/** MAC 简称：段块内只放得下后两段，完整地址在 tooltip 与事件卡里 */
function shortMac(mac: string): string {
  const parts = mac.split(':');
  return parts.length >= 2 ? parts.slice(-2).join(':') : mac;
}

/** 稳定色相：同一来源在所有视图里颜色一致；避开 0±25 的红色，红色留给重传与严重级 */
function hueOf(mac: string): number {
  let h = 0;
  for (let i = 0; i < mac.length; i++) h = (h * 31 + mac.charCodeAt(i)) % 300;
  return 30 + (h % 250);
}

function fmtClock(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export interface ContentionLanesProps {
  /** 抢占段（按时间升序） */
  segments: ContentionSegment[];
  /** 接力交接边 */
  handoffs: ContentionHandoff[];
  /** 目标流的重传点（可多个）：时间线按时间顺序逐个排出 */
  retransmits?: ContentionRetransmit[];
  /** 数据缺口：跨信道排除、扫描截断、样本不足，原样展示 */
  gaps?: string[];
  /** 时间轴：t0 起始时刻、span 跨度（ms），与 TimeSequenceView 的 sequenceRange 同口径 */
  range: { t0: number; span: number };
  /** 最多分几道，超出来源合并为「其他」 */
  maxLanes?: number;
  /** 是否显示图例与图注 */
  showLegend?: boolean;
  /** 点段块 / 重传点跳帧（协议解码） */
  onGotoFrame?: (index: number) => void;
  /** 紧凑模式：事件卡内的窄幅带，行高更小、图例省略 */
  compact?: boolean;
}

export function ContentionLanes({
  segments, handoffs, retransmits, gaps, range,
  maxLanes = 3, showLegend = true, onGotoFrame, compact = false,
}: ContentionLanesProps) {
  const segs = segments ?? [];
  const handoffList = handoffs ?? [];
  const gapList = gaps ?? [];
  const retryList = retransmits ?? [];
  const span = range?.span && range.span > 0 ? range.span : 1;
  const t0 = range?.t0 ?? 0;
  /** 窗口起点 = 最早的事件元素，用于 tooltip 里的相对偏移 */
  const windowStart = segs.length ? Math.min(...segs.map((s) => s.startMs)) : t0;

  /** 分道：按累计空口降序排来源，超出 maxLanes 的合并到最后一道 */
  const parties = (() => {
    const acc = new Map<string, { mac: string; us: number }>();
    for (const s of segs) {
      const cur = acc.get(s.party.mac) ?? { mac: s.party.mac, us: 0 };
      cur.us += s.airtimeUs;
      acc.set(s.party.mac, cur);
    }
    return [...acc.values()].sort((a, b) => b.us - a.us);
  })();
  const laneMacs = parties.slice(0, maxLanes).map((p) => p.mac);
  const laneOf = (mac: string) => {
    const i = laneMacs.indexOf(mac);
    return i >= 0 ? i : maxLanes;
  };
  const laneCount = Math.max(1, laneMacs.length + (parties.length > maxLanes ? 1 : 0));
  const rowH = compact ? 18 : 22;
  const trackH = laneCount * rowH;

  const pct = (ms: number) => Math.min(100, Math.max(0, ((ms - t0) / span) * 100));

  if (!segs.length && !retryList.length) {
    return (
      <div className={compact ? 'rounded border border-border/50 bg-background/50 px-2 py-1.5' : 'rounded-md border border-border/50 bg-card/40 px-2.5 py-2'}>
        <p className="text-[10.5px] leading-snug text-muted-foreground">
          <span className="text-amber-400/90">未发现</span>
          {gapList.length ? ` · ${gapList[0]}` : ' · 该事件窗口内没有可判定的他方抢占帧'}
        </p>
        {!compact && gapList.length > 1 && (
          <ul className="mt-1 space-y-0.5">
            {gapList.slice(1).map((g, i) => (
              <li key={i} className="text-[10px] leading-snug text-muted-foreground/85">· {g}</li>
            ))}
          </ul>
        )}
      </div>
    );
  }

  return (
    <div className={compact ? 'space-y-1' : 'space-y-1.5'}>
      {/* 轨道主体：段块 / 重传竖线 / 释放端点 / 接力箭头共用一套时间比例尺 */}
      <div
        className="relative w-full overflow-hidden rounded bg-card/50 ring-1 ring-inset ring-border/40"
        style={{ height: trackH + (compact ? 6 : 10) }}
        role="group"
        aria-label="抢占段与重传时序轨道"
      >
        {/* 道背景线：让「谁是第几道」在窄幅带里也读得出来 */}
        {Array.from({ length: laneCount }).map((_, i) => (
          <span
            key={`lane-${i}`}
            className="pointer-events-none absolute left-0 right-0 border-t border-dashed border-border/30"
            style={{ top: (i + 1) * rowH }}
          />
        ))}

        {/* 抢占段 */}
        {segs.map((s) => {
          const left = pct(s.startMs);
          const width = Math.max(0.5, pct(s.endMs) - left);
          const hue = hueOf(s.party.mac);
          const top = laneOf(s.party.mac) * rowH + 3;
          const label = `${s.party.ssid ?? shortMac(s.party.mac)} · ${s.frames} 帧`;
          return (
            <button
              key={s.id}
              type="button"
              onClick={() => onGotoFrame?.(s.firstFrame)}
              aria-label={`${KIND_LABEL[s.party.kind]} ${s.party.mac} 抢占段，帧 #${s.firstFrame}–#${s.lastFrame}`}
              title={`${KIND_LABEL[s.party.kind]} ${s.party.mac}${s.party.ssid ? ` (${s.party.ssid})` : ''}\n`
                + `段 ${fmtClock(s.startMs)} → ${fmtClock(s.endMs)}（${Math.round(s.endMs - s.startMs)}ms / ${s.frames} 帧 / ${Math.round(s.airtimeUs)}µs）\n`
                + `帧 #${s.firstFrame}–#${s.lastFrame}（相对窗口 ${Math.round(s.startMs - windowStart)}ms 起）\n`
                + `释放 ${fmtClock(s.release.atMs)} · ${RELEASE_LABEL[s.release.evidence]}（帧 #${s.release.frameIndex}）`}
              className="absolute z-10 flex items-center overflow-hidden rounded-sm px-1 text-[9px] leading-none transition-all duration-100 hover:brightness-125 focus:outline-none focus-visible:ring-1 focus-visible:ring-primary"
              style={{
                left: `${left}%`,
                width: `${width}%`,
                top,
                height: rowH - 6,
                background: `hsl(${hue} 65% 45% / 0.34)`,
                border: `1px solid hsl(${hue} 75% 58% / 0.75)`,
                color: `hsl(${hue} 85% 82%)`,
              }}
            >
              <span className="truncate font-hex">{width > 8 ? label : ''}</span>
            </button>
          );
        })}

        {/* 释放端点：段右缘的短竖线，一眼看出「松手」发生在哪一刻 */}
        {segs.map((s) => (
          <span
            key={`rel-${s.id}`}
            className="pointer-events-none absolute z-20 w-px bg-amber-400/80"
            style={{ left: `${pct(s.release.atMs)}%`, top: laneOf(s.party.mac) * rowH + 1, height: rowH - 2 }}
            title={`释放 ${fmtClock(s.release.atMs)} · ${RELEASE_LABEL[s.release.evidence]}`}
          />
        ))}

        {/* 重传点：目标流从这一帧开始重传，通高竖线保证在任何道都能看到 */}
        {retryList.map((rt, ri) => (
          <button
            key={`rt-${rt.frameIndex}-${ri}`}
            type="button"
            onClick={() => onGotoFrame?.(rt.frameIndex)}
            aria-label={`重传起点 帧 #${rt.frameIndex}`}
            title={`重传起点 帧 #${rt.frameIndex} @ ${fmtClock(rt.tsMs)}`
              + (rt.firstAttemptFrame !== undefined
                ? `\n首传帧 #${rt.firstAttemptFrame}${rt.waitedMs !== undefined ? `，等待 ${rt.waitedMs}ms` : ''}`
                : `\n${rt.note ?? '未回溯到首传帧'}`)}
            className="absolute z-30 flex w-3 -translate-x-1/2 justify-center focus:outline-none focus-visible:ring-1 focus-visible:ring-red-400"
            style={{ left: `${pct(rt.tsMs)}%`, top: 0, height: trackH }}
          >
            <span className="w-px bg-red-400/90" />
            <span
              className="absolute top-0 size-0 border-x-2 border-t-[3px] border-x-transparent border-t-red-400"
              aria-hidden
            />
          </button>
        ))}

        {/* 接力交接：A 释放后 B 立刻接上，标在交接时刻并显示间隔 */}
        {handoffList.map((h, i) => {
          const left = pct(h.atMs);
          const fromLane = laneOf(h.fromMac);
          const toLane = laneOf(h.toMac);
          const top = Math.max(fromLane, toLane) * rowH + rowH - 6;
          return (
            <span
              key={`ho-${i}`}
              className="pointer-events-none absolute z-20 flex -translate-x-1/2 items-center gap-0.5 rounded bg-amber-400/15 px-1 text-[8.5px] leading-none text-amber-300 ring-1 ring-amber-400/40"
              style={{ left: `${left}%`, top }}
              title={`接力 ${shortMac(h.fromMac)} → ${shortMac(h.toMac)} @ ${fmtClock(h.atMs)}，间隔 ${h.gapMs}ms`}
            >
              <span aria-hidden>⇢</span>
              <span className="font-hex">{compact ? '' : `${h.gapMs}ms`}</span>
            </span>
          );
        })}
      </div>

      {/* 图例：段块 / 重传 / 释放 / 接力 四种符号的语义必须写清 */}
      {showLegend && !compact && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[9.5px] text-muted-foreground">
          <span className="flex items-center gap-1">
            <i className="inline-block h-2 w-4 rounded-sm bg-sky-400/30 ring-1 ring-sky-400/70" aria-hidden />
            抢占段
          </span>
          <span className="flex items-center gap-1">
            <i className="inline-block h-3 w-px bg-red-400" aria-hidden />
            重传起点
          </span>
          <span className="flex items-center gap-1">
            <i className="inline-block h-3 w-px bg-amber-400" aria-hidden />
            释放
          </span>
          <span className="flex items-center gap-1">
            <span className="text-amber-300" aria-hidden>⇢</span>
            接力交接
          </span>
          {retryList.length > 0 && (
            <span className="ml-auto font-hex">
              重传 {retryList.map((r) => `#${r.frameIndex}`).join(' / ')}
              {retryList[0].firstAttemptFrame !== undefined && ` ← 首传 #${retryList[0].firstAttemptFrame}`}
            </span>
          )}
        </div>
      )}

      {/* 数据缺口：跨信道排除、扫描截断、缺 seq 都如实写出，不做静默忽略 */}
      {gapList.length > 0 && (
        <p className="text-[9.5px] leading-snug text-amber-400/80">
          {compact ? gapList[0] : gapList.join(' · ')}
        </p>
      )}
    </div>
  );
}
