// ============ BSS 扫描视图：管理帧清单 + 设备去重 + 漫游轨迹 + 伪 AP 告警 ============
import { Fragment, useMemo, useState } from 'react';
import { EyeOff, RadioTower, Search, ShieldAlert, Signal, Users, Wifi } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { analyzeBss } from '@/lib/bss-scan';
import { SECURITY_META } from '@/lib/security-profile';
import type { BssEntry, BssScanResult } from '@/types/pcap';

type SortKey = 'rogue' | 'channel' | 'clients' | 'beacon';

const SORT_LABEL: Record<SortKey, string> = {
  rogue: '伪AP 分',
  channel: '信道',
  clients: '客户端数',
  beacon: '信标间隔',
};

/** 伪 AP 分值 → 配色（越高越可疑，与异常徽标同一套红/橙/灰语汇） */
function rogueTone(score: number): string {
  if (score >= 60) return 'text-red-400';
  if (score >= 30) return 'text-amber-400';
  return 'text-muted-foreground';
}

function Metric({ label, value, tone, Icon }: { label: string; value: string | number; tone?: string; Icon?: typeof Wifi }) {
  return (
    <div className="flex items-center gap-2 rounded border border-border/60 bg-card/60 px-2.5 py-1.5">
      {Icon && <Icon size={13} className={tone ?? 'text-primary'} />}
      <span className="text-[10.5px] text-muted-foreground">{label}</span>
      <span className={`font-hex text-[12px] font-semibold ${tone ?? 'text-foreground'}`}>{value}</span>
    </div>
  );
}

function SecurityBadge({ bss }: { bss: BssEntry }) {
  const meta = SECURITY_META[bss.security] ?? SECURITY_META.unknown;
  return (
    <span className="inline-flex items-center gap-1">
      <span
        className="rounded px-1.5 py-0.5 text-[10.5px] font-medium"
        style={{ color: meta.color, background: `${meta.color}22`, boxShadow: `inset 0 0 0 1px ${meta.color}55` }}
      >
        {meta.label}
      </span>
      {bss.ciphers.length > 0 && <span className="font-hex text-[10px] text-muted-foreground">{bss.ciphers.join('/')}</span>}
    </span>
  );
}

export function BssScanPanel() {
  const { state } = useAnalysis();
  const frames = state.summary?.frames;
  const scan: BssScanResult | null = useMemo(
    () => (frames && frames.length ? analyzeBss(frames) : null),
    [frames],
  );
  const [query, setQuery] = useState('');
  const [onlyHidden, setOnlyHidden] = useState(false);
  const [onlyRogue, setOnlyRogue] = useState(false);
  const [onlyMgmtOnly, setOnlyMgmtOnly] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>('rogue');
  const [expanded, setExpanded] = useState<string | null>(null);

  const rows = useMemo(() => {
    if (!scan) return [] as BssEntry[];
    const q = query.trim().toLowerCase();
    const list = scan.bss.filter((b) => {
      if (onlyHidden && !b.hiddenSsid) return false;
      if (onlyRogue && b.rogueScore < 30) return false;
      if (onlyMgmtOnly && b.clients > 0) return false;
      if (!q) return true;
      return (
        (b.ssid ?? '').toLowerCase().includes(q) ||
        b.bssid.toLowerCase().includes(q) ||
        String(b.channel ?? '').includes(q) ||
        b.ciphers.join(' ').toLowerCase().includes(q)
      );
    });
    const sorted = [...list];
    sorted.sort((a, b) => {
      if (sortKey === 'rogue') return b.rogueScore - a.rogueScore || (b.clients - a.clients);
      if (sortKey === 'clients') return b.clients - a.clients || b.frames - a.frames;
      if (sortKey === 'beacon') return (a.beaconIntervalTu ?? 0) - (b.beaconIntervalTu ?? 0);
      return (a.channel ?? 999) - (b.channel ?? 999);
    });
    return sorted;
  }, [scan, query, onlyHidden, onlyRogue, onlyMgmtOnly, sortKey]);

  if (!scan) {
    return (
      <div className="grid min-h-[240px] place-items-center p-6 text-center">
        <div>
          <Wifi size={22} className="mx-auto mb-2 text-muted-foreground" />
          <p className="text-[12px] text-muted-foreground">尚未载入抓包文件</p>
        </div>
      </div>
    );
  }

  const roamings = scan.roamings.slice(0, 12);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* 概览指标 */}
      <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border/60 bg-card/30 px-3 py-2">
        <Metric Icon={RadioTower} label="BSS" value={scan.bss.length} />
        <Metric Icon={Wifi} label="去重设备" value={scan.uniqueDevices} />
        <Metric Icon={Users} label="STA" value={scan.uniqueStations} />
        <Metric
          Icon={Signal}
          label="随机 MAC"
          value={scan.randomizedStations}
          tone={scan.randomizedStations > 0 ? 'text-amber-400' : undefined}
        />
        <Metric Icon={EyeOff} label="隐藏 SSID" value={scan.hiddenBss} />
        <Metric
          Icon={ShieldAlert}
          label="伪 AP 告警"
          value={scan.rogueAlerts.length}
          tone={scan.rogueAlerts.length ? 'text-red-400' : 'text-emerald-400'}
        />
      </div>

      {/* 纯管理帧抓包提示：流分析建不出 STA↔AP 流，这里才是本抓包的分析入口 */}
      {scan.mgmtOnly && (
        <div className="shrink-0 border-b border-border/60 bg-amber-400/10 px-3 py-2 text-[11px] text-amber-200">
          本抓包只有管理帧（Beacon / Probe / 关联类），没有 STA↔AP 数据流量。流列表与异常诊断会显示 0 条属于正常现象，
          请以本视图的 BSS 清单、设备去重与漫游轨迹作为分析依据。
        </div>
      )}

      {/* 筛选与排序 */}
      <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border/60 px-3 py-1.5">
        <div className="flex items-center gap-1 rounded border border-border/60 bg-background px-2 py-1">
          <Search size={12} className="text-muted-foreground" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="SSID / BSSID / 信道 / 套件"
            className="w-[168px] bg-transparent text-[11.5px] outline-none placeholder:text-muted-foreground/70"
          />
        </div>
        {([
          ['hidden', '仅隐藏', onlyHidden, setOnlyHidden],
          ['rogue', '仅可疑', onlyRogue, setOnlyRogue],
          ['mgmt', '仅无客户端', onlyMgmtOnly, setOnlyMgmtOnly],
        ] as const).map(([k, label, on, set]) => (
          <button
            key={k}
            onClick={() => set(!on)}
            aria-pressed={on}
            className={`rounded border px-2 py-1 text-[11px] transition-colors duration-150 ${
              on
                ? 'border-primary/50 bg-primary/15 text-primary'
                : 'border-border/60 text-muted-foreground hover:bg-secondary hover:text-foreground'
            }`}
          >
            {label}
          </button>
        ))}
        <span className="ml-auto text-[10.5px] text-muted-foreground">排序</span>
        {(Object.keys(SORT_LABEL) as SortKey[]).map((k) => (
          <button
            key={k}
            onClick={() => setSortKey(k)}
            aria-pressed={sortKey === k}
            className={`rounded px-2 py-1 text-[11px] transition-colors duration-150 ${
              sortKey === k ? 'bg-primary/15 text-primary' : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
            }`}
          >
            {SORT_LABEL[k]}
          </button>
        ))}
        <span className="font-hex text-[10.5px] text-muted-foreground">{rows.length}/{scan.bss.length}</span>
      </div>

      {/* BSS 表格 */}
      <div className="min-h-0 flex-1 overflow-auto">
        {rows.length === 0 ? (
          <div className="grid min-h-[160px] place-items-center p-6 text-center text-[12px] text-muted-foreground">
            当前筛选条件下没有 BSS
          </div>
        ) : (
          <table className="w-full border-collapse text-[11.5px]">
            <thead className="sticky top-0 z-10 bg-card/95 backdrop-blur">
              <tr className="text-left text-[10.5px] text-muted-foreground">
                <th className="px-3 py-1.5 font-medium">SSID</th>
                <th className="px-2 py-1.5 font-medium">BSSID</th>
                <th className="px-2 py-1.5 font-medium">信道</th>
                <th className="px-2 py-1.5 font-medium">加密</th>
                <th className="px-2 py-1.5 font-medium">信标间隔</th>
                <th className="px-2 py-1.5 text-right font-medium">客户端</th>
                <th className="px-2 py-1.5 text-right font-medium">RSSI</th>
                <th className="px-3 py-1.5 text-right font-medium">伪AP</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((b) => {
                const isOpen = expanded === b.bssid;
                return (
                  <Fragment key={b.bssid}>
                    <tr
                      onClick={() => setExpanded(isOpen ? null : b.bssid)}
                      className={`cursor-pointer border-t border-border/40 transition-colors duration-150 ${
                        isOpen ? 'bg-primary/10' : 'hover:bg-secondary/60'
                      }`}
                    >
                      <td className="max-w-[180px] px-3 py-1.5">
                        <div className="flex items-center gap-1">
                          <span className="truncate font-medium text-foreground" title={b.ssid ?? ''}>
                            {b.hiddenSsid ? <span className="italic text-muted-foreground">（隐藏 SSID）</span> : b.ssid || '（无 SSID）'}
                          </span>
                          {b.pmfRequired && (
                            <span className="rounded bg-violet-400/15 px-1 text-[9.5px] text-violet-300" title="PMF 强制（WPA3）">
                              PMF
                            </span>
                          )}
                          {b.localAdminBssid && (
                            <span className="rounded bg-red-400/15 px-1 text-[9.5px] text-red-300" title="BSSID 为本地管理地址（伪 AP 强特征）">
                              LA
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="font-hex px-2 py-1.5 text-muted-foreground">{b.bssid}</td>
                      <td className="font-hex px-2 py-1.5 text-foreground">
                        {b.channel ?? '-'}
                        {b.band && <span className="ml-1 text-[10px] text-muted-foreground">{b.band}</span>}
                      </td>
                      <td className="px-2 py-1.5"><SecurityBadge bss={b} /></td>
                      <td className="font-hex px-2 py-1.5 text-muted-foreground">
                        {b.beaconIntervalTu ? `${b.beaconIntervalTu} TU` : '-'}
                      </td>
                      <td className="font-hex px-2 py-1.5 text-right text-foreground">{b.clients}</td>
                      <td className="font-hex px-2 py-1.5 text-right text-muted-foreground">
                        {b.rssiAvg !== undefined ? `${Math.round(b.rssiAvg)}` : '-'}
                      </td>
                      <td className={`font-hex px-3 py-1.5 text-right font-semibold ${rogueTone(b.rogueScore)}`}>
                        {b.rogueScore}
                      </td>
                    </tr>
                    {isOpen && (
                      <tr key={`${b.bssid}-detail`} className="border-t border-border/40 bg-background/60">
                        <td colSpan={8} className="px-3 py-2">
                          <div className="grid gap-2 md:grid-cols-2">
                            <div>
                              <p className="mb-1 text-[10.5px] font-semibold text-foreground">判定依据</p>
                              {b.rogueReasons.length ? (
                                <ul className="list-disc space-y-0.5 pl-4 text-[10.5px] text-muted-foreground">
                                  {b.rogueReasons.map((r) => <li key={r}>{r}</li>)}
                                </ul>
                              ) : (
                                <p className="text-[10.5px] text-muted-foreground">未触发伪 AP 特征</p>
                              )}
                            </div>
                            <div className="space-y-0.5 text-[10.5px] text-muted-foreground">
                              <p>信标 {b.beacons} 次 · 探测响应 {b.probeResponses} 次 · 可见帧 {b.frames}</p>
                              <p>AKM：{b.akms.length ? b.akms.join(' / ') : '—'}</p>
                              <p>序列号倒退 {b.seqRegressions} 次 · TSF 倒退 {b.tsfRegressions} 次</p>
                              <p>
                                信号 {b.rssiMin !== undefined ? `${Math.round(b.rssiMin)}` : '-'} ~{' '}
                                {b.rssiMax !== undefined ? `${Math.round(b.rssiMax)}` : '-'} dBm
                              </p>
                              <p className="font-hex">首见 {new Date(b.firstMs).toLocaleTimeString()} · 末见 {new Date(b.lastMs).toLocaleTimeString()}</p>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* 漫游轨迹 */}
      <div className="max-h-[180px] shrink-0 overflow-auto border-t border-border/60 bg-card/30 px-3 py-2">
        <p className="mb-1 flex items-center gap-1.5 text-[10.5px] font-semibold text-foreground">
          <RadioTower size={12} className="text-primary" /> 漫游轨迹
          <span className="font-hex font-normal text-muted-foreground">{scan.roamings.length} 段</span>
        </p>
        {roamings.length === 0 ? (
          <p className="text-[10.5px] text-muted-foreground">未观测到同一设备跨 BSSID 切换</p>
        ) : (
          <ul className="space-y-0.5">
            {roamings.map((r, i) => (
              <li key={`${r.staMac}-${r.atMs}-${i}`} className="font-hex flex flex-wrap items-center gap-1 text-[10.5px] text-muted-foreground">
                <span className="text-foreground">{r.staMac}</span>
                <span>·</span>
                <span title={r.fromSsid}>{r.fromSsid || r.fromBssid.slice(-5)}</span>
                <span className="text-primary">→</span>
                <span title={r.toSsid}>{r.toSsid || r.toBssid.slice(-5)}</span>
                <span className="text-muted-foreground/70">静默 {(r.gapMs / 1000).toFixed(1)}s</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
