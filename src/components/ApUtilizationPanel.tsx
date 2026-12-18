// ============ AP 信道资源利用率分析面板 ============
import { useMemo, useState } from 'react';
import { GaugeCircle, RadioTower, SignalHigh, TriangleAlert, ChevronDown, Scale, Clock } from 'lucide-react';
import type { ApUtilization } from '@/types/pcap';
import { useAnalysis } from '@/lib/analysis-store';
import { GRADE_META } from '@/lib/ap-utilization';
import { NeighborInterference } from './NeighborInterference';

const MAC_SHORT = (m: string) => m.split(':').slice(-3).join(':');

/** 空口时间四分解配色：有效数据 / 重传 / 管理帧 / 控制帧 */
const BUDGET_META = [
  { key: 'dataPct', label: '有效数据', color: '#38bdf8' },
  { key: 'retryPct', label: '重传', color: '#f87171' },
  { key: 'mgmtPct', label: '管理帧', color: '#a78bfa' },
  { key: 'ctrlPct', label: '控制帧', color: '#fbbf24' },
] as const;

/** 迷你趋势图：500ms 桶 airtime 利用率折线 */
function Sparkline({ data, color }: { data: Array<[number, number]>; color: string }) {
  const path = useMemo(() => {
    if (data.length < 2) return '';
    const xs = data.map((d) => d[0]);
    const minX = Math.min(...xs);
    const maxX = Math.max(...xs);
    const span = maxX - minX || 1;
    const W = 260;
    const H = 44;
    return data
      .map(([t, v], i) => {
        const x = ((t - minX) / span) * W;
        const y = H - (Math.min(100, Math.max(0, v)) / 100) * (H - 4) - 2;
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }, [data]);
  if (!path) return null;
  return (
    <svg viewBox="0 0 260 44" className="h-11 w-full" preserveAspectRatio="none">
      {[25, 50, 75].map((g) => (
        <line key={g} x1={0} x2={260} y1={(44 * g) / 100} y2={(44 * g) / 100} stroke="currentColor" strokeWidth={0.5} className="text-border/50" />
      ))}
      <path d={`${path} L260,44 L0,44 Z`} fill={color} opacity={0.12} />
      <path d={path} fill="none" stroke={color} strokeWidth={1.4} strokeLinejoin="round" />
    </svg>
  );
}

/**
 * 空口时间预算条：把「满了」拆成「被什么吃掉」。
 * 满 airtime 场景下这一条比单一百分比有用得多——重传占比高是链路问题，
 * 控制帧占比高是小包/低速率放大的典型信号。
 */
function AirtimeBudget({ u }: { u: ApUtilization }) {
  const b = u.airtimeBudget;
  if (!b) return null;
  const total = BUDGET_META.reduce((n, m) => n + Math.max(0, b[m.key]), 0);
  if (total <= 0) return null;
  return (
    <div className="mt-2">
      <div className="mb-1 flex items-center justify-between text-[10px] text-muted-foreground">
        <span className="inline-flex items-center gap-1">
          <Clock size={10} /> 空口时间预算 · 窗口 {(b.windowMs / 1000).toFixed(1)}s · 空闲 {b.idlePct}%
        </span>
        <span>四项合计 {Math.round(total)}%</span>
      </div>
      <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-secondary/70" title="按空口时间占比切分">
        {BUDGET_META.map((m) => {
          const v = Math.max(0, b[m.key]);
          return v > 0 ? <div key={m.key} style={{ width: `${(v / Math.max(100, total)) * 100}%`, background: m.color }} /> : null;
        })}
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[9.5px] text-muted-foreground">
        {BUDGET_META.map((m) => (
          <span key={m.key} className="inline-flex items-center gap-1">
            <i className="size-1.5 rounded-full" style={{ background: m.color }} />
            {m.label} <b className="font-hex font-semibold text-foreground/80">{b[m.key]}%</b>
          </span>
        ))}
      </div>
    </div>
  );
}

function Meter({ label, title, value, unit, tone, onExpand, expanded }: { label: string; title?: string; value: number; unit: string; tone: string; onExpand?: () => void; expanded?: boolean }) {
  const pct = Math.min(100, Math.max(0, value));
  return (
    <div>
      <div className="flex items-baseline justify-between text-[10.5px]" title={title}>
        <span className="text-muted-foreground">{label}</span>
        <span className={`font-hex font-semibold ${tone}`}>
          {value.toFixed(1)}
          <span className="ml-0.5 text-[9px] text-muted-foreground">{unit}</span>
        </span>
      </div>
      <div className="mt-1 h-1 overflow-hidden rounded-full bg-secondary/70">
        <div className="h-full rounded-full transition-all duration-500" style={{ width: `${pct}%`, background: tone.includes('red') ? '#f87171' : tone.includes('amber') ? '#fbbf24' : tone.includes('emerald') ? '#34d399' : '#38bdf8' }} />
      </div>
      {onExpand && (
        <button
          onClick={(e) => { e.stopPropagation(); onExpand(); }}
          className="mt-1 inline-flex items-center gap-0.5 text-[9.5px] text-muted-foreground transition-colors hover:text-primary"
          aria-expanded={expanded}
        >
          <ChevronDown size={10} className={`transition-transform duration-200 ${expanded ? 'rotate-180' : ''}`} />
          {expanded ? '收起依据' : '查看依据'}
        </button>
      )}
    </div>
  );
}

/**
 * 公平性依据：Jain 公式中间量 + 每 STA 空口时间分配。
 * 口径从「帧数」改为「空口时间」——多 STA 单 AP 下，帧数相同的两个终端占用可以差数倍。
 */
function FairnessBasis({ u }: { u: ApUtilization }) {
  const basis = u.fairnessBasis ?? [];
  const n = u.fairnessStaCount ?? 0;
  const sum = u.fairnessBasisSum ?? 0;
  const sqSum = u.fairnessBasisSqSum ?? 0;
  const verdict =
    u.fairnessIndex >= 0.75
      ? { text: '各 STA 空口时间分配均衡，机会分配公平', tone: 'text-emerald-400' }
      : u.fairnessIndex >= 0.5
        ? { text: '存在轻度倾斜，个别 STA 占用明显偏多', tone: 'text-amber-400' }
        : { text: '分配严重不均，少数 STA 挤占大部分空口时间', tone: 'text-red-400' };
  const maxAir = Math.max(0.001, ...basis.map((b) => b.airtimeMs));
  const top = basis[0];

  return (
    <div className="mt-2 rounded-md border border-border/60 bg-secondary/30 p-2.5 text-[10.5px]">
      <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-foreground/90">
        <Scale size={11} className="text-primary" />
        公平性指数结论依据
      </div>
      <p className="mb-2 leading-relaxed text-muted-foreground">
        采用 Jain's fairness index 衡量各 STA 的<b className="mx-0.5 text-foreground">空口时间</b>分配均衡度：
        <span className="mx-1 rounded bg-background/60 px-1 font-hex text-foreground">J = (Σxi)² / (n · Σxi²)</span>
        xi 为该 STA 累计空口时长，取值 0~1，越接近 1 越公平。
      </p>
      <div className="mb-2 grid grid-cols-2 gap-x-3 gap-y-1 font-hex text-muted-foreground sm:grid-cols-4">
        <span>n（STA 数）<b className="ml-1 text-foreground">{n}</b></span>
        <span>Σxi(ms)<b className="ml-1 text-foreground">{sum}</b></span>
        <span>Σxi²<b className="ml-1 text-foreground">{sqSum}</b></span>
        <span>J<b className="ml-1 text-foreground">{u.fairnessIndex.toFixed(3)}</b></span>
      </div>
      <p className={`mb-2 leading-relaxed ${verdict.tone}`}>结论：{verdict.text}</p>
      {top && (
        <p className="mb-2 leading-relaxed text-muted-foreground">
          占用最高 <span className="font-hex text-foreground select-text">{top.staMac}</span>
          ：{top.airtimeMs}ms / 占 {top.sharePct}%，单帧平均 {top.avgFrameUs}µs
          {top.avgFrameUs > 900 ? '（小包 + 低速率，单帧就很贵）' : ''}
          {top.retryPct > 15 ? `，重传 ${top.retryPct}%` : ''}。
        </p>
      )}
      {basis.length ? (
        <div className="space-y-1">
          <div className="text-[10px] text-muted-foreground">
            各 STA 空口时间分配{basis.length < n ? `（仅列前 ${basis.length} 个，共 ${n} 个）` : ''}
          </div>
          {basis.map((b) => (
            <div key={b.staMac} className="flex items-center gap-2">
              <span className="w-[92px] shrink-0 font-hex text-[10px] text-foreground/80 select-text" title={`${b.staMac} · ${b.frames} 帧 · 单帧 ${b.avgFrameUs}µs`}>
                {b.staMac}
              </span>
              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-background/70" title={`${b.airtimeMs}ms / ${b.sharePct}%`}>
                <div className="h-full rounded-full bg-primary/70" style={{ width: `${(b.airtimeMs / maxAir) * 100}%` }} />
              </div>
              <span className="w-[112px] shrink-0 text-right font-hex text-[10px] text-muted-foreground">
                {b.airtimeMs}ms · {b.sharePct}%
                {b.retryPct > 0 && <span className={b.retryPct > 15 ? ' text-red-400' : ' text-amber-400/90'}> ↻{b.retryPct}%</span>}
              </span>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-[10px] text-muted-foreground">该 AP 下未识别到关联 STA 的数据帧，公平性按单终端处理（J=1）。</p>
      )}
    </div>
  );
}

function UtilCard({ u, active, onClick }: { u: ApUtilization; active: boolean; onClick: () => void }) {
  const meta = GRADE_META[u.grade];
  // 公平性依据独立展开，与卡片整体的时间线展开互不影响
  // ?fair=1 时默认展开首个 AP 的依据，便于截图验收展开态
  const [showFairness, setShowFairness] = useState(() => {
    if (typeof window === 'undefined') return false;
    return new URLSearchParams(window.location.search).get('fair') === '1';
  });
  return (
    // 外层不能用 <button>：卡片内含「查看依据」按钮，button 嵌套 button 是非法 HTML
    // （React 会报 hydration 校验错误）。用 role=button + tabIndex 保留键盘可达性。
    <div
      role="button"
      tabIndex={0}
      onClick={onClick}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onClick();
        }
      }}
      className={`w-full cursor-pointer rounded-lg border p-3 text-left transition-all duration-200 outline-none focus-visible:ring-1 focus-visible:ring-primary/60 ${
        active ? 'border-primary/60 bg-primary/[0.07] shadow-[0_0_0_1px_rgba(56,189,248,0.25)]' : 'border-border/60 bg-card/50 hover:border-border hover:bg-card'
      }`}
    >
      <div className="flex items-center gap-2">
        <RadioTower size={13} className="shrink-0 text-muted-foreground" />
        <span className="truncate text-[12.5px] font-semibold">{u.ssid || <span className="italic text-muted-foreground">隐藏 SSID</span>}</span>
        <span className="font-hex text-[10.5px] text-muted-foreground select-text">{u.apMac}</span>
        <span
          className="ml-auto shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ring-1"
          style={{ color: meta.color, borderColor: meta.color, background: `${meta.color}1a`, boxShadow: `inset 0 0 0 1px ${meta.color}40` }}
        >
          {meta.label}
        </span>
      </div>
      <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-2">
        <Meter
          label="信道占用 Airtime"
          title="含数据、管理、控制帧与重传的实际发送时长（按实测速率折算）"
          value={u.airtimeUtilPct}
          unit="%"
          tone={u.airtimeUtilPct > 70 ? 'text-red-400' : u.airtimeUtilPct > 40 ? 'text-amber-400' : 'text-emerald-400'}
        />
        <Meter label="重传占比 Retry" title="retry 位置位帧 / 总帧" value={u.retryPct} unit="%" tone={u.retryPct > 25 ? 'text-red-400' : u.retryPct > 12 ? 'text-amber-400' : 'text-sky-400'} />
        <Meter label="管理帧开销" title="管理帧占用的空口时间比例（按时间口径，不是帧数）" value={u.mgmtOverheadPct} unit="%" tone="text-sky-400" />
        <Meter
          label="公平性指数 Jain"
          title="按每 STA 空口时间计算，不是按帧数"
          value={u.fairnessIndex * 100}
          unit=""
          tone={u.fairnessIndex < 0.5 ? 'text-red-400' : u.fairnessIndex < 0.75 ? 'text-amber-400' : 'text-emerald-400'}
          onExpand={() => setShowFairness((v) => !v)}
          expanded={showFairness}
        />
      </div>
      <AirtimeBudget u={u} />
      <NeighborInterference u={u} />
      {showFairness && <FairnessBasis u={u} />}
      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-muted-foreground">
        <span className="font-hex">信道 {u.channel ?? '?'}</span>
        {u.band && (
          <span
            className={`rounded px-1 py-px font-mono text-[9.5px] font-bold ring-1 ${
              u.band === '6G'
                ? 'bg-violet-500/15 text-violet-300 ring-violet-500/40'
                : u.band === '5G'
                  ? 'bg-sky-500/15 text-sky-300 ring-sky-500/40'
                  : 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
            }`}
            title={`工作频段 ${u.band}`}
          >
            {u.band}
          </span>
        )}
        {(u.pmfRequired || u.pmfCapable) && (
          <span
            className={`rounded px-1 py-px font-mono text-[9.5px] font-bold ring-1 ${u.pmfRequired ? 'bg-rose-500/15 text-rose-300 ring-rose-500/40' : 'bg-teal-500/15 text-teal-300 ring-teal-500/40'}`}
            title={u.pmfRequired ? 'RSN IE 宣告 PMF required（管理帧保护强制，WPA3 特征）' : 'RSN IE 宣告 PMF capable（管理帧保护可选）'}
          >
            {u.pmfRequired ? 'PMF 强制' : 'PMF 可选'}
          </span>
        )}
        {!hasDataFlow(u) && (
          <span
            className="rounded bg-secondary px-1 py-px text-[9.5px] font-bold text-muted-foreground ring-1 ring-border"
            title="抓包内没有该 BSS 的数据帧（只见到 Beacon 等管理帧），因此重传率/管理开销只反映它自身的广播，不代表负载压力"
          >
            仅信标
          </span>
        )}
        <span className="inline-flex items-center gap-1"><SignalHigh size={11} />在线 STA {u.assocStas}</span>
        <span className="font-hex">吞吐 {(u.throughputKbps / 1000).toFixed(2)} Mbps</span>
        <span className={u.coChannelBssids > 3 ? 'text-amber-400' : ''}>同频 BSS {u.coChannelBssids}</span>
      </div>
      {active && (
        <div className="mt-2">
          <div className="mb-1 flex items-center justify-between text-[10px] text-muted-foreground">
            <span>Airtime 时间线（每 500ms）</span>
            <span>峰值 {Math.max(0, ...u.timeline.map((t) => t[1])).toFixed(0)}%</span>
          </div>
          <Sparkline data={u.timeline} color={meta.color} />
          <p className="mt-1.5 rounded bg-secondary/50 px-2 py-1.5 text-[10.5px] leading-relaxed text-muted-foreground">
            <TriangleAlert size={10} className="mr-1 inline-block align-[-1px]" />
            {meta.advice}
          </p>
        </div>
      )}
    </div>
  );
}

/** 只发管理/控制帧、没有数据帧的 BSS：能证明「它在这」，但不能代表负载压力 */
function hasDataFlow(u: { airtimeBudget?: { dataPct?: number }; assocStas: number }) {
  return (u.airtimeBudget?.dataPct ?? 0) > 0 || u.assocStas > 0;
}

export function ApUtilizationPanel() {
  const { state } = useAnalysis();
  // 按目标组（activeGroupId = tg_<bssid 去冒号>）收敛 AP 列表：选中某台 AP 后只看它
  const focusedAp = state.activeGroupId ? state.activeGroupId.replace(/^tg_/, '') : null;
  const list = useMemo(() => {
    if (!focusedAp) return state.utilization;
    // 只按聚焦 AP 收敛，不再回退全量：回退会让用户误以为列表仍是该 AP 的数据，
    // 实际混进了全网其它 BSS；聚焦 AP 无利用率数据时改走下面的专用空态
    return state.utilization.filter((u) => u.apMac.replace(/:/g, '') === focusedAp);
  }, [state.utilization, focusedAp]);
  const [sel, setSel] = useState<string | null>(null);

  // 无数据流的 BSS 排末尾，且不参与「压力最大」标题位：
  // 否则 1 个被重传的 Beacon 就会让 0.1% 占用的邻区 AP 抢走标题，读者会误判全网拥塞点
  const sorted = useMemo(
    () =>
      [...list].sort(
        (a, b) =>
          Number(hasDataFlow(b)) - Number(hasDataFlow(a)) || b.airtimeUtilPct - a.airtimeUtilPct,
      ),
    [list],
  );
  const worst = sorted.find(hasDataFlow);

  if (!sorted.length) {
    // 聚焦了某台 AP 却没有利用率数据：明确说明原因与退出路径，不静默显示全网列表
    if (focusedAp) {
      return (
        <div className="grid flex-1 place-items-center p-6 text-center">
          <div>
            <GaugeCircle size={26} className="mx-auto mb-2 text-muted-foreground/60" />
            <p className="text-[12.5px] text-muted-foreground">当前选中的 AP 未产生可评估的空口帧</p>
            <p className="mt-1 font-hex text-[11px] text-muted-foreground/70">{state.activeGroupId?.replace(/^tg_/, '')}</p>
            <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground/70">
              该 AP 可能只发 Beacon 而无数据流；在左侧「目标组」取消选中即可查看全部 AP。
            </p>
          </div>
        </div>
      );
    }
    return (
      <div className="grid flex-1 place-items-center p-6 text-center">
        <div>
          <GaugeCircle size={26} className="mx-auto mb-2 text-muted-foreground/60" />
          <p className="text-[12.5px] text-muted-foreground">当前抓包中未识别到 AP（Beacon / 数据帧缺少 BSSID 信息）</p>
          <p className="mt-1 text-[11px] text-muted-foreground/70">导入含 Beacon 或 ToDS/FromDS 数据帧的 802.11 抓包后即可评估信道资源占用。</p>
        </div>
      </div>
    );
  }

  return (
    <div className="thin-scroll min-h-0 flex-1 overflow-y-auto p-3">
      <div className="mb-2.5 flex items-center gap-2 rounded-md border border-border/60 bg-card/40 px-3 py-2 text-[11px] text-muted-foreground">
        <GaugeCircle size={13} className="text-primary" />
        按实测速率折算帧时长（含管理/控制帧与重传）：共监测 <span className="font-hex text-foreground">{sorted.length}</span> 个 BSS
        {worst && (
          <>
            ，压力最大 <span className="font-hex text-foreground">{MAC_SHORT(worst.apMac)}</span>
            <span className="font-hex" style={{ color: GRADE_META[worst.grade].color }}>
              {' '}
              {worst.airtimeUtilPct.toFixed(1)}%
            </span>
          </>
        )}
        <span className="ml-auto hidden md:inline">点击卡片展开时间线与优化建议</span>
      </div>
      <div className="flex flex-col gap-2">
        {sorted.map((u) => (
          <UtilCard key={u.apMac} u={u} active={sel === u.apMac} onClick={() => setSel(sel === u.apMac ? null : u.apMac)} />
        ))}
      </div>
    </div>
  );
}
