// ============ 单次事件的抢占叙事块：谁抢 / 谁重传 / 何时释放 / 谁接力 ============
// 排障现场问的是四件事，不是一句「受邻区影响」：
//   1) 这一次是谁在抢（点名到 BSSID 或同 AP 的 STA，给出占用的帧数与空口时长）
//   2) 我这条流从哪一帧开始重传（含首传帧与等待时长）
//   3) 抢占方什么时候释放（给出判定依据，而不是含糊的「已恢复」）
//   4) 谁接着接力抢占（交接边与间隔）
// 结论一律来自事件窗口内真实采到的帧；取不到就写「未发现」并给出原因，
// 绝不用 AP 邻区统计或 TCP 端点信息顶替。所有帧号都可点击跳到协议解码。
import { useAnalysis } from '@/lib/analysis-store';
import { FramePeek } from './FramePeekCard';
import type { ContentionNarrative, ContentionParty, ContentionRelease, StreamEvent } from '@/types/pcap';
import { ArrowRight, Crosshair, Info, Radio, Repeat2, TimerOff, Unplug } from 'lucide-react';

/** 抢占方配色：按 MAC 稳定哈希取值，同一方在段块、图例、文字里颜色一致 */
const PARTY_COLORS = ['#38bdf8', '#fbbf24', '#a78bfa', '#34d399', '#fb7185', '#22d3ee'];

function colorOf(mac: string): string {
  let h = 0;
  for (let i = 0; i < mac.length; i++) h = (h * 31 + mac.charCodeAt(i)) | 0;
  return PARTY_COLORS[Math.abs(h) % PARTY_COLORS.length];
}

function shortMac(mac: string): string {
  const parts = mac.split(':');
  return parts.length >= 2 ? parts.slice(-2).join(':') : mac;
}

function fmtClock(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function fmtDur(ms: number): string {
  if (!Number.isFinite(ms)) return '—';
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${Math.round(ms)}ms`;
}

function fmtUs(us: number): string {
  return us >= 1000 ? `${(us / 1000).toFixed(1)}ms` : `${Math.round(us)}µs`;
}

/** 释放依据的中文口径：把「怎么判的」说清楚，避免被当成实测释放时刻 */
const RELEASE_LABEL: Record<ContentionRelease['evidence'], string> = {
  'target-resumed': '目标流恢复成功发送（强证据）',
  'busy-ended': '该方确已停发，但窗口内目标流没有成功帧',
  'still-active': '窗口结束时仍在发送，未观察到释放',
  unverified: '窗口内采不到足以判定的帧',
};

/** 重传确认来源的中文口径 */
const SUCCESS_LABEL: Record<string, string> = {
  ack: 'ACK 确认',
  blockack: 'BlockAck 确认',
  'next-seq': '下一序列号',
  resumed: '目标流恢复',
};

function partyLabel(p: ContentionParty): string {
  const who = p.kind === 'peer-bss' ? '邻区 BSS' : '同 AP 其他 STA';
  return p.ssid ? `${who} ${p.ssid}（${p.mac}）` : `${who} ${p.mac}`;
}

/** 帧号按钮：悬停浮出该帧原始 pcap 速览；点一下把右列协议树切到该帧（无选中异常点时先选中本事件锚点） */
function FrameChip({ index, label, onClick }: { index?: number; label?: string; onClick: (i: number) => void }) {
  if (index === undefined) return null;
  return (
    // 原生 title 去掉：速览卡已经给出更完整的帧数据，两层提示叠加反而互相遮挡
    <FramePeek index={index}>
      <button
        type="button"
        onClick={(ev) => { ev.stopPropagation(); onClick(index); }}
        className="font-hex inline-flex items-center gap-0.5 rounded bg-primary/10 px-1 py-px text-[9.5px] font-semibold text-primary ring-1 ring-primary/30 transition-colors hover:bg-primary/20"
      >
        #{index}
        {label && <span className="font-normal text-primary/70">{label}</span>}
      </button>
    </FramePeek>
  );
}

/** 一行问答：问题固定，结论为空时统一写「未发现」+ 原因 */
function NarrativeRow({
  icon, question, children, missing, reason,
}: {
  icon: React.ReactNode;
  question: string;
  children?: React.ReactNode;
  missing?: boolean;
  reason?: string;
}) {
  return (
    <div className="flex gap-1.5 border-b border-border/30 py-1 last:border-0">
      <span className="mt-px shrink-0 text-muted-foreground/70">{icon}</span>
      <div className="min-w-0 flex-1">
        <p className="text-[9.5px] leading-tight text-muted-foreground">{question}</p>
        {missing ? (
          <p className="mt-0.5 text-[10.5px] leading-snug text-amber-400/90">
            未发现{reason ? `：${reason}` : ''}
          </p>
        ) : (
          <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[10.5px] leading-snug text-foreground/90">
            {children}
          </div>
        )}
      </div>
    </div>
  );
}

/** 窄幅时序带：段块 + 重传竖线 + 释放端点 + 接力箭头，全部按事件窗口换算 */
function NarrativeStrip({
  n, onGotoFrame,
}: {
  n: ContentionNarrative;
  onGotoFrame: (i: number) => void;
}) {
  const span = Math.max(1, n.window.endMs - n.window.startMs);
  const pct = (ms: number) => Math.max(0, Math.min(100, ((ms - n.window.startMs) / span) * 100));
  const segs = n.segments ?? [];

  return (
    <div className="mt-1.5">
      <div className="relative h-9 overflow-hidden rounded border border-border/50 bg-background/70">
        {segs.length === 0 && (
          <span className="absolute inset-0 grid place-items-center text-[9.5px] text-muted-foreground/70">
            窗口内未采到他方帧，无法排出抢占段
          </span>
        )}
        {segs.map((s) => {
          const left = pct(s.startMs);
          const width = Math.max(0.8, pct(s.endMs) - left);
          const color = colorOf(s.party.mac);
          return (
            <FramePeek key={s.id} index={s.firstFrame}>
              <button
                type="button"
                onClick={(ev) => { ev.stopPropagation(); onGotoFrame(s.firstFrame); }}
                className="absolute top-2 h-3.5 rounded-sm transition-opacity hover:opacity-100"
                style={{
                  left: `${left}%`, width: `${width}%`, color,
                  background: `color-mix(in srgb, ${color} 32%, transparent)`,
                  border: `1px solid color-mix(in srgb, ${color} 70%, transparent)`,
                  opacity: 0.9,
                }}
              />
            </FramePeek>
          );
        })}
        {/* 释放端点：已确认释放画实线，未确认画虚线并标明它只是最后观测帧 */}
        {segs.map((s) => (
          <span
            key={`${s.id}_rel`}
            title={s.release.confirmsRelease
              ? `释放 ${fmtClock(s.release.atMs)} · 帧 #${s.release.frameIndex}`
              : `未观察到释放 · 最后观测帧 #${s.release.frameIndex} @ ${fmtClock(s.release.atMs)}`}
            className={s.release.confirmsRelease
              ? 'pointer-events-none absolute top-2 h-3.5 w-px'
              : 'pointer-events-none absolute top-2 h-3.5 border-l border-dashed'}
            style={s.release.confirmsRelease
              ? { left: `${pct(s.release.atMs)}%`, background: colorOf(s.party.mac), opacity: 0.85 }
              : { left: `${pct(s.release.atMs)}%`, borderColor: colorOf(s.party.mac), opacity: 0.65 }}
          />
        ))}
        {/* 接力交接：交接时刻的向下箭头 */}
        {(n.handoffs ?? []).map((h, i) => (
          <span
            key={`ho_${i}`}
            title={`接力：${shortMac(h.fromMac)} → ${shortMac(h.toMac)}，间隔 ${h.gapMs}ms`}
            className="pointer-events-none absolute top-0.5 -translate-x-1/2 text-[9px] leading-none text-foreground/60"
            style={{ left: `${pct(h.atMs)}%` }}
          >
            ▼
          </span>
        ))}
        {/* 重传点：目标流的重传起始帧（悬停速览见 FramePeek） */}
        {n.retransmit && (
          <FramePeek index={n.retransmit.frameIndex}>
            <button
              type="button"
              onClick={(ev) => { ev.stopPropagation(); onGotoFrame(n.retransmit!.frameIndex); }}
              className="absolute top-1.5 h-4.5 w-0.5 -translate-x-1/2 bg-red-400"
              style={{ left: `${pct(n.retransmit.tsMs)}%` }}
            />
          </FramePeek>
        )}
        <span className="absolute bottom-0.5 left-1 font-hex text-[8.5px] text-muted-foreground/60">
          {fmtClock(n.window.startMs)}
        </span>
        <span className="absolute bottom-0.5 right-1 font-hex text-[8.5px] text-muted-foreground/60">
          {fmtClock(n.window.endMs)} · 扫描 {n.scannedFrames} 帧
        </span>
      </div>
      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[9px] text-muted-foreground">
        <span className="flex items-center gap-1">
          <i className="inline-block h-2 w-3 rounded-sm bg-sky-400/40 ring-1 ring-sky-400/70" /> 抢占段
        </span>
        <span className="flex items-center gap-1">
          <i className="inline-block h-2 w-px bg-red-400" /> 重传起点
        </span>
        <span className="flex items-center gap-1">
          <i className="inline-block h-2 w-px bg-foreground/40" /> 释放（已确认）
        </span>
        <span className="flex items-center gap-1">
          <i className="inline-block h-2 border-l border-dashed border-foreground/40" /> 未确认（最后观测帧）
        </span>
        {n.retransmit?.successFrame !== undefined && (
          <span className="flex items-center gap-1">
            <i className="inline-block size-1.5 rounded-full bg-emerald-400" /> 重传确认
          </span>
        )}
        <span className="flex items-center gap-1">▼ 接力交接</span>
        {n.targetChannel !== undefined && <span className="font-hex">目标 ch{n.targetChannel}</span>}
      </div>
    </div>
  );
}

export function ContentionNarrativeBlock({
  e, onGotoFrame,
}: {
  e: StreamEvent;
  /** 外部跳转（EventCard 需要先把异常点对齐到本事件，再切帧）；缺省时自行派发 */
  onGotoFrame?: (index: number) => void;
}) {
  const { state, dispatch } = useAnalysis();
  const n = e.contention;

  const gotoFrame = (index: number) => {
    if (onGotoFrame) { onGotoFrame(index); return; }
    const anchor = e.anomalyIds?.[0];
    if (!state.selectedAnomalyId && anchor) dispatch({ type: 'SELECT_ANOMALY', id: anchor });
    dispatch({ type: 'SELECT_FRAME', index });
  };

  // 非抢占类事件（应用层/传输层）没有叙事可讲，直接不渲染，避免占位
  if (!n) return null;

  const pre = n.preemptor;
  const rt = n.retransmit;
  const rel = n.release;
  const ho = n.handoff;
  const gaps = n.gaps ?? [];

  return (
    <div className="rounded border border-border/50 bg-background/50 px-2 py-1.5" onClick={(ev) => ev.stopPropagation()}>
      <div className="mb-1 flex items-center gap-1.5">
        <Radio size={10} className="text-primary" />
        <span className="text-[10px] font-semibold text-foreground">本次事件的抢占时序</span>
        <span className="font-hex text-[9px] text-muted-foreground">
          {n.segments?.length ?? 0} 段 / {n.handoffs?.length ?? 0} 次接力
        </span>
        <span className="ml-auto font-hex text-[9px] text-muted-foreground/80">
          {fmtClock(n.window.startMs)} – {fmtClock(n.window.endMs)}
        </span>
      </div>

      <div>
        {/* 1. 谁在抢占 */}
        <NarrativeRow
          icon={<Radio size={9} />}
          question="谁在抢占"
          missing={!pre}
          reason="窗口内没有可成段的他方帧"
        >
          {pre && (
            <>
              <i className="size-1.5 shrink-0 rounded-full" style={{ background: colorOf(pre.party.mac) }} />
              <span className="font-hex font-semibold" style={{ color: colorOf(pre.party.mac) }}>
                {shortMac(pre.party.mac)}
              </span>
              <span className="text-muted-foreground">
                {pre.party.kind === 'peer-bss' ? '他方 BSS' : '同 AP 其他 STA'}
                {pre.party.ssid ? ` · ${pre.party.ssid}` : ''}
                {pre.party.channel !== undefined ? ` · ch${pre.party.channel}` : ''}
              </span>
              <span className="font-hex text-muted-foreground">
                {pre.frames} 帧 / {fmtUs(pre.airtimeUs)} / 占他方空口 {pre.sharePct}%
              </span>
              {n.segments?.find((s) => s.id === pre.segmentId) && (
                <>
                  <FrameChip
                    index={n.segments.find((s) => s.id === pre.segmentId)!.firstFrame}
                    label="起"
                    onClick={gotoFrame}
                  />
                  <FrameChip
                    index={n.segments.find((s) => s.id === pre.segmentId)!.lastFrame}
                    label="止"
                    onClick={gotoFrame}
                  />
                </>
              )}
            </>
          )}
        </NarrativeRow>

        {/* 2. 谁从哪一帧开始重传 */}
        <NarrativeRow
          icon={<Repeat2 size={9} />}
          question="谁从哪一帧开始重传"
          missing={!rt}
          reason="事件窗口内没有重传位（retry）帧"
        >
          {rt && (
            <>
              <span className="text-muted-foreground">本流重传起点</span>
              <FrameChip index={rt.frameIndex} onClick={gotoFrame} />
              {rt.firstAttemptFrame !== undefined ? (
                <>
                  <span className="text-muted-foreground">首传</span>
                  <FrameChip index={rt.firstAttemptFrame} onClick={gotoFrame} />
                  <span className="font-hex text-muted-foreground">等待 {fmtDur(rt.waitedMs ?? 0)}</span>
                </>
              ) : (
                <span className="text-[10px] text-amber-400/85">{rt.note ?? '未找到首传帧'}</span>
              )}
              {rt.seq !== undefined && <span className="font-hex text-[9.5px] text-muted-foreground/80">seq {rt.seq}</span>}
              {rt.retryCount !== undefined && rt.retryCount > 1 && (
                <span className="font-hex text-[9.5px] text-muted-foreground">重发 {rt.retryCount} 次</span>
              )}
              {rt.lastRetryFrame !== undefined && rt.lastRetryFrame !== rt.frameIndex && (
                <>
                  <span className="text-[9.5px] text-muted-foreground">链尾</span>
                  <FrameChip index={rt.lastRetryFrame} onClick={gotoFrame} />
                </>
              )}
              {rt.successFrame !== undefined ? (
                <>
                  <span className="rounded bg-emerald-400/15 px-1 py-px text-[9.5px] font-semibold text-emerald-400/90 ring-1 ring-emerald-400/30">
                    {SUCCESS_LABEL[rt.successKind ?? ''] ?? '已确认'}
                  </span>
                  <FrameChip index={rt.successFrame} onClick={gotoFrame} />
                </>
              ) : (
                <span className="text-[9.5px] text-amber-400/85">{rt.successNote ?? '未观察到确认'}</span>
              )}
            </>
          )}
        </NarrativeRow>

        {/* 3. 抢占方何时释放 */}
        <NarrativeRow
          icon={<Unplug size={9} />}
          question={rel && !rel.confirmsRelease ? '抢占方是否释放' : '抢占方何时释放'}
          missing={!rel}
          reason="没有成段的抢占方，谈不上释放"
        >
          {rel && (
            <>
              {rel.confirmsRelease ? (
                <>
                  <span className="font-hex">{fmtClock(rel.atMs)}</span>
                  <FrameChip index={rel.frameIndex} label="释放" onClick={gotoFrame} />
                </>
              ) : (
                <>
                  <span className="text-[10px] font-semibold text-amber-400/90">未观察到释放</span>
                  <span className="text-muted-foreground">最后观测</span>
                  <FrameChip index={rel.frameIndex} label="最后观测帧" onClick={gotoFrame} />
                  <span className="font-hex text-muted-foreground">{fmtClock(rel.atMs)}</span>
                </>
              )}
              <span className={rel.confirmsRelease ? 'text-emerald-400/85' : 'text-amber-400/85'}>
                {RELEASE_LABEL[rel.evidence]}
              </span>
            </>
          )}
        </NarrativeRow>

        {/* 4. 谁接力抢占 */}
        <NarrativeRow
          icon={<ArrowRight size={9} />}
          question="谁接着接力抢占"
          missing={!ho}
          reason="相邻抢占段之间没有满足交接条件的切换（间隔 ≤20ms 且来源不同）"
        >
          {ho && (
            <>
              <span className="font-hex" style={{ color: colorOf(ho.fromMac) }}>{shortMac(ho.fromMac)}</span>
              <ArrowRight size={10} className="text-muted-foreground" />
              <span className="font-hex" style={{ color: colorOf(ho.toMac) }}>{shortMac(ho.toMac)}</span>
              <span className="font-hex text-muted-foreground">@ {fmtClock(ho.atMs)}，间隔 {ho.gapMs}ms</span>
              {(n.handoffs?.length ?? 0) > 1 && (
                <span className="text-[9.5px] text-muted-foreground/80">（共 {n.handoffs.length} 次，见下）</span>
              )}
            </>
          )}
        </NarrativeRow>
      </div>

      <NarrativeStrip n={n} onGotoFrame={gotoFrame} />

      {/* 分段明细：每一段都可点帧号核对，避免只给一条「主要抢占方」概括 */}
      {(n.segments?.length ?? 0) > 1 && (
        <div className="mt-1.5 space-y-0.5">
          {n.segments.map((s, i) => (
            <div key={s.id} className="flex flex-wrap items-center gap-1 text-[9.5px] text-muted-foreground">
              <span className="font-hex text-muted-foreground/60">{i + 1}</span>
              <i className="size-1.5 rounded-full" style={{ background: colorOf(s.party.mac) }} />
              <span className="font-hex" style={{ color: colorOf(s.party.mac) }}>{shortMac(s.party.mac)}</span>
              <span>{fmtClock(s.startMs)}–{fmtClock(s.endMs)}</span>
              <FrameChip index={s.firstFrame} onClick={gotoFrame} />
              <span>→</span>
              <FrameChip index={s.lastFrame} onClick={gotoFrame} />
              <span>{s.frames} 帧 / {fmtUs(s.airtimeUs)}</span>
              <span className={s.release.confirmsRelease ? 'text-emerald-400/80' : 'text-amber-400/80'}>
                {s.release.confirmsRelease ? RELEASE_LABEL[s.release.evidence] : `未观察到释放 · ${RELEASE_LABEL[s.release.evidence]}`}
              </span>
            </div>
          ))}
        </div>
      )}

      {gaps.length > 0 && (
        <div className="mt-1.5 border-t border-border/40 pt-1">
          {gaps.map((g, i) => (
            <p key={i} className="flex items-start gap-1 text-[9.5px] leading-snug text-amber-400/85">
              <Info size={9} className="mt-px shrink-0" />
              <span>{g}</span>
            </p>
          ))}
        </div>
      )}

      <p className="mt-1 flex items-center gap-1 text-[9px] text-muted-foreground/70">
        <Crosshair size={8} /> 结论只取本次事件窗口内的帧；AP 邻区统计不参与判定
        {pre === undefined && gaps.length === 0 && (
          <span className="ml-1 flex items-center gap-0.5 text-amber-400/80">
            <TimerOff size={8} /> 无他方帧可核对
          </span>
        )}
      </p>
    </div>
  );
}
