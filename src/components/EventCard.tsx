// ============ 单事件卡：一眼读出「哪个 AP / 哪个 STA / 发生了什么 / 受谁影响 / 证据」 ============
// 事件时间线原先是一行一个类型 + 计数，排障时看不出归属，也看不出归因。
// 事件卡把归属拆成三段：身份（AP/STA/信道/SSID）、归因（谁影响/为什么）、证据（可逐条核对）。
// 无证据一律显示「未发现直接归因证据」，不写猜测。
// 展开区顶部接「抢占叙事」四行问答：谁抢、从哪一帧开始重传、何时释放、谁接力；
// 帧号可点，点击后先选中该事件的异常点、再把上下文帧切到目标帧（ContextInspector 据此换协议树）。
import { useCallback, useState } from 'react';
import { ChevronDown, ChevronRight, Clock, Crosshair, Radio, TriangleAlert } from 'lucide-react';
import type { StreamEvent } from '@/types/pcap';
import { FRAME_STATUS_META, STATUS_LAYER_META, statusLayer } from '@/types/pcap';
import { StatusBadge } from '@/components/StatusBadge';
import { ContentionNarrativeBlock } from '@/components/ContentionNarrativeBlock';
import { FramePeek } from '@/components/FramePeekCard';
import { useAnalysis } from '@/lib/analysis-store';
import { NO_ATTRIBUTION } from '@/lib/event-attribution';
import { onClickUnlessSelecting } from '@/lib/text-selection';

const STATE_LABEL: Record<StreamEvent['state'], string> = {
  open: '进行中',
  closed: '已结束',
  merged: '已合并',
  escalated: '已升级',
  orphan: '孤立',
};

const STATE_TONE: Record<StreamEvent['state'], string> = {
  open: 'text-sky-400 bg-sky-400/10 ring-sky-400/40',
  closed: 'text-muted-foreground bg-secondary/60 ring-border',
  merged: 'text-violet-400 bg-violet-400/10 ring-violet-400/40',
  escalated: 'text-red-400 bg-red-400/10 ring-red-400/40',
  orphan: 'text-amber-400 bg-amber-400/10 ring-amber-400/40',
};

const SEV_TONE: Record<StreamEvent['severity'], string> = {
  critical: 'text-red-400',
  warning: 'text-amber-400',
  info: 'text-sky-400',
};

const SEV_LABEL: Record<StreamEvent['severity'], string> = {
  critical: '严重',
  warning: '警告',
  info: '提示',
};

export function fmtTime(ms: number) {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function fmtDur(ms: number) {
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${Math.round(ms)}ms`;
}

export function EventCard({ e, onGoto }: { e: StreamEvent; onGoto: () => void }) {
  const [open, setOpen] = useState(false);
  const { state, dispatch } = useAnalysis();
  const layer = STATUS_LAYER_META[statusLayer(e.type)];
  const meta = FRAME_STATUS_META[e.type];
  const evidence = e.evidence ?? [];

  /**
   * 帧号跳转：ContextInspector 只有在该事件的异常点被选中后才渲染上下文帧，
   * 所以先补选中（不能依赖用户之前选中的是别的异常点），再切帧。
   * SELECT_ANOMALY 会把 selectedFrameIndex 归零，两个动作必须按此顺序派发。
   */
  const gotoFrame = useCallback((index: number) => {
    const anomalyId = e.anomalyIds[0];
    if (anomalyId && state.selectedAnomalyId !== anomalyId) {
      dispatch({ type: 'SELECT_ANOMALY', id: anomalyId });
    }
    dispatch({ type: 'SELECT_FRAME', index });
    if (import.meta.env.DEV) console.log('[EventCard] 帧号跳转', { event: e.id, anomalyId, index });
  }, [dispatch, e.anomalyIds, e.id, state.selectedAnomalyId]);

  return (
    <article
      onClick={onClickUnlessSelecting(() => setOpen((v) => !v))}
      className="group cursor-pointer rounded border border-border/60 bg-card/50 px-3 py-2.5 transition-colors hover:border-primary/35 hover:bg-card"
    >
      {/* 第一行：严重度 + 类型徽标 + 状态 + 时间 + 持续 */}
      <div className="flex flex-wrap items-center gap-2">
        <span className={`text-[10px] font-bold ${SEV_TONE[e.severity]}`}>{SEV_LABEL[e.severity]}</span>
        <StatusBadge status={e.type} />
        <span className={`inline-block whitespace-nowrap rounded px-1 py-px text-[9px] ring-1 ${STATE_TONE[e.state]}`}>
          {STATE_LABEL[e.state]}
        </span>
        <span className="font-hex ml-auto flex items-center gap-1 text-[10px] text-muted-foreground">
          <Clock size={9} /> {fmtTime(e.startMs)} · 持续 {fmtDur(e.durationMs)} · {e.anomalyIds.length} 点
        </span>
      </div>

      {/* 第二行：主体责任——哪个 AP、哪个 STA、哪个频点 */}
      <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px]">
        <span className="inline-flex items-center gap-1 text-foreground select-text">
          <Radio size={11} className="text-primary" />
          {e.ssid || e.hiddenSsid ? (
            <>
              <span className="font-semibold">{e.ssid ?? '隐藏 SSID'}</span>
              <span className="font-hex text-[10px] text-muted-foreground">{e.apMac ?? '归属未确定'}</span>
            </>
          ) : (
            // 无 Beacon/无 SSID 时直接给 BSSID：比「未知 SSID」更可用，也与左侧流列表口径一致
            <span className="font-hex font-semibold">{e.apMac ?? '归属未确定'}</span>
          )}
        </span>
        {e.channel !== undefined && (
          <span className="font-hex rounded bg-secondary/70 px-1.5 py-px text-[10px] text-foreground/85">
            ch{e.channel}
            {e.band ? ` · ${e.band}` : ''}
          </span>
        )}
        {e.staMac && (
          <span className="font-hex text-[10px] text-muted-foreground select-text">STA {e.staMac}</span>
        )}
        <span
          className="ml-auto shrink-0 text-[10px] font-semibold"
          style={{ color: meta?.color }}
          title={layer.label}
        >
          {layer.glyph} {layer.label}
        </span>
      </div>

      {/* 第三行：归因（受谁影响）+ 峰值（真实指标） */}
      <div className="mt-1.5 space-y-1">
        <p className={`text-[11px] leading-snug ${e.attribution ? 'text-foreground/90' : 'text-amber-400/80'}`}>
          {e.attribution ?? NO_ATTRIBUTION}
        </p>
        {e.impact && (
          <p className="text-[10.5px] leading-snug text-muted-foreground">受影响：{e.impact}</p>
        )}
      </div>

      {/* 第四行：指标 + 下钻 */}
      <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[10px]">
        <span className="rounded bg-secondary/60 px-1.5 py-px text-foreground/85">
          {e.peakLabel ?? '峰值'} <span className="font-hex font-semibold">{Math.round(e.peakMs)}{e.peakUnit ?? 'ms'}</span>
        </span>
        <button
          onClick={(ev) => { ev.stopPropagation(); setOpen((v) => !v); }}
          aria-expanded={open}
          className="flex items-center gap-0.5 rounded px-1.5 py-px text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
        >
          {open ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
          证据 {evidence.length ? `${evidence.length} 条` : '（未发现）'}
        </button>
        <button
          onClick={(ev) => { ev.stopPropagation(); onGoto(); }}
          className="ml-auto flex items-center gap-1 rounded bg-primary/15 px-2 py-0.5 text-[10px] font-medium text-primary ring-1 ring-primary/40 transition-colors hover:bg-primary/25"
        >
          <Crosshair size={10} /> 定位异常点与上下文
        </button>
      </div>

      {open && (
        <div className="mt-2 space-y-1.5 rounded border border-border/50 bg-background/60 px-2 py-1.5">
          {/* 抢占叙事：谁在抢 / 从哪一帧开始重传 / 何时释放 / 谁接力。取不到数据的行显示「未发现」 */}
          {e.contention ? (
            <ContentionNarrativeBlock e={e} onGotoFrame={gotoFrame} />
          ) : (
            <p className="text-[10.5px] text-amber-400/80">
              未发现本次事件的抢占叙事证据（该事件不含重传或空口抢占帧）。
            </p>
          )}

          <div className="border-t border-border/40 pt-1.5">
            {evidence.length ? (
              <ul className="space-y-0.5">
                {evidence.map((t, i) => (
                  <li key={i} className="flex gap-1 text-[10.5px] leading-snug text-muted-foreground select-text">
                    <TriangleAlert size={9} className="mt-0.5 shrink-0 text-amber-400/70" />
                    <span>{t}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-[10.5px] text-amber-400/80">未发现可核对证据：该事件只有异常标签，没有可定位的帧或邻区/信号数据。</p>
            )}
            <p className="font-hex mt-1 flex flex-wrap items-center gap-1 text-[9.5px] text-muted-foreground/80">
              帧范围
              <FramePeek index={e.frameStart}>
                <button
                  type="button"
                  onClick={(ev) => { ev.stopPropagation(); gotoFrame(e.frameStart); }}
                  className="rounded bg-secondary/60 px-1 py-px text-[9.5px] text-foreground/85 transition-colors hover:bg-accent"
                >
                  #{e.frameStart}
                </button>
              </FramePeek>
              –
              <FramePeek index={e.frameEnd}>
                <button
                  type="button"
                  onClick={(ev) => { ev.stopPropagation(); gotoFrame(e.frameEnd); }}
                  className="rounded bg-secondary/60 px-1 py-px text-[9.5px] text-foreground/85 transition-colors hover:bg-accent"
                >
                  #{e.frameEnd}
                </button>
              </FramePeek>
              <span className="ml-1">峰值时刻 {fmtTime(e.peakAtMs)}</span>
            </p>
          </div>
        </div>
      )}
    </article>
  );
}
