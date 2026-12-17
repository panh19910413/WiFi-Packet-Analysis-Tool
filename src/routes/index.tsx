// ============ pcap 分析工作台首页装配 ============
import { useEffect, useState } from 'react';
import { createFileRoute } from '@tanstack/react-router';
import { Activity, GaugeCircle, GitBranch, GitCommitHorizontal, KeyRound, RadioTower, Server, ShieldAlert, UploadCloud, Waves } from 'lucide-react';
import { AnalysisProvider, useAnalysis, loadDemo, loadDemoScenario } from '@/lib/analysis-store';
import { DropZone } from '@/components/DropZone';
import { FlowList } from '@/components/FlowList';
import { AnomalyTable } from '@/components/AnomalyTable';
import { ContextInspector } from '@/components/ContextInspector';
import { BatchExportBar } from '@/components/BatchExportBar';
import { BackupSettings } from '@/components/BackupSettings';
import { KeyPanel } from '@/components/KeyPanel';
import { ApUtilizationPanel } from '@/components/ApUtilizationPanel';
import { DecryptedViewer } from '@/components/DecryptedViewer';
import { ParseDiagnostics } from '@/components/ParseDiagnostics';
import { TimeSequenceView } from '@/components/TimeSequenceView';
import { TargetGroupPanel } from '@/components/TargetGroupPanel';
import { StreamPatternPanel } from '@/components/StreamPatternPanel';
import { EventTimeline } from '@/components/EventTimeline';
import { RemoteSourcePanel } from '@/components/RemoteSourcePanel';

const autoDemo = typeof window!=='undefined' && new URLSearchParams(window.location.search).get('autoDemo')==='1' || new URLSearchParams(window.location.search).get('demo')!==null;

export const Route = createFileRoute('/')({ component: Workbench });

const LINKTYPE_LABEL: Record<number, string> = {
  0: 'IEEE 802.11', 1: 'Ethernet', 105: '802.11 Radiotap+AVS', 127: 'Radiotap (802.11)', 147: 'Prism',
};

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function StatChip({ Icon, label, value, tone }: { Icon: typeof Activity; label: string; value: string; tone?: string }) {
  return (
    <div className="flex items-center gap-2 rounded border border-border/60 bg-card/60 px-3 py-1.5">
      <Icon size={14} className={tone ?? 'text-primary'} />
      <span className="text-[11px] text-muted-foreground">{label}</span>
      <span className="font-hex text-[12px] font-semibold text-foreground">{value}</span>
    </div>
  );
}

type CenterView = 'anomaly' | 'events' | 'utilization' | 'decrypted' | 'sequence';

function Workbench() {
  return (
    <AnalysisProvider>
      <WorkbenchInner />
    </AnalysisProvider>
  );
}

function WorkbenchInner() {
  const { state, dispatch } = useAnalysis();
  const [view, setView] = useState<CenterView>(() => {
    const v = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('view') : null;
    return v === 'utilization' || v === 'decrypted' || v === 'sequence' || v === 'events' ? v : 'anomaly';
  });
  const s = state.summary;
  const dec = state.decryption;
  const [showRemote, setShowRemote] = useState(false);

  // 验收辅助：?autoDemo=1 时自动载入演示抓包；?sel=<异常ID> 自动选中该异常点（复现点击行→检查器渲染路径）
  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    const dm = q.get('demo');
    if (dm) loadDemoScenario(dm, dispatch, q.get('sel') ?? undefined); else if (autoDemo) loadDemo(dispatch, q.get('sel') ?? undefined);
  }, [dispatch]);

  // URL 分享态：view / sel / filter 变化时静默写回查询串，便于复制地址还原现场
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const q = new URLSearchParams(window.location.search);
    q.set('view', view);
    if (state.selectedAnomalyId) q.set('sel', state.selectedAnomalyId); else q.delete('sel');
    const f = q.get('filter');
    if (!f) q.delete('filter');
    window.history.replaceState(null, '', `${window.location.pathname}?${q.toString()}`);
  }, [view, state.selectedAnomalyId]);

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-background text-foreground">
      {/* 顶栏 */}
      <header className="flex shrink-0 items-center gap-3 border-b border-border/70 bg-sidebar/80 px-4 py-2.5 backdrop-blur-md">
        <div className="flex items-center gap-2.5">
          <div className="grid size-8 place-items-center rounded bg-primary/15 ring-1 ring-primary/40">
            <Waves size={16} className="text-primary" />
          </div>
          <div>
            <h1 className="text-[13px] font-bold leading-tight tracking-wide">
              PACKET<span className="text-primary">SCOPE</span>
            </h1>
            <p className="text-[10px] leading-tight text-muted-foreground">Wi-Fi STA↔AP 流分析工作台 · 本地解析与解密</p>
          </div>
        </div>
        {s && (
          <div className="ml-4 hidden items-center gap-2 lg:flex">
            <StatChip Icon={RadioTower} label="文件" value={`${s.fileName} · ${fmtBytes(s.fileSize)}`} />
            <StatChip Icon={Activity} label="帧数" value={String(s.totalFrames)} />
            <StatChip
              Icon={ShieldAlert}
              label="异常点"
              value={String(s.anomalies.length)}
              tone={s.anomalies.length ? 'text-red-400' : 'text-emerald-400'}
            />
            {dec.encryptedTotal > 0 && (
              <StatChip
                Icon={KeyRound}
                label="解密"
                value={`${dec.decryptedCount}/${dec.encryptedTotal}`}
                tone={dec.installed.length ? 'text-emerald-400' : 'text-amber-400'}
              />
            )}
          </div>
        )}
        {!s && (
          <div className="ml-auto hidden items-center gap-1.5 text-[11px] text-muted-foreground md:flex">
            <UploadCloud size={13} /> 拖入 .pcap / .pcapng 即可分析，数据不出本机
          </div>
        )}
        {/* 结果输出目录设置：常驻顶栏，任意视图可达 */}
        <div className={`${s ? 'ml-auto' : ''} flex items-center gap-2`}>
          <button
            type="button"
            onClick={() => setShowRemote((v) => !v)}
            title="配置远端抓包源，一键拉取分析"
            className={`flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium transition-colors duration-150 ${
              showRemote
                ? 'border-primary/60 bg-primary/15 text-primary'
                : 'border-border/60 text-muted-foreground hover:bg-secondary hover:text-foreground'
            }`}
          >
            <Server size={12} />
            远端抓包源
          </button>
          <BackupSettings />
        </div>
      </header>

      {/* 远端抓包源面板：顶栏入口展开，分析进行中也可随时切换数据源 */}
      {showRemote && (
        <div className="shrink-0 border-b border-border/70 bg-card/40 px-4 py-3">
          <div className="mx-auto max-w-3xl">
            <RemoteSourcePanel />
          </div>
        </div>
      )}

      {/* 解析诊断（仅当存在跳过帧/错误聚合/警告时出现） */}
      <ParseDiagnostics />

      {/* 主体 */}
      <main className="min-h-0 flex-1 overflow-hidden">
        {!s ? (
          <DropZone />
        ) : (
          <div className="grid h-full min-h-0 grid-cols-1 gap-px overflow-y-auto bg-border/40 xl:grid-cols-[300px_minmax(0,1fr)_420px] xl:overflow-hidden">
            {/* 左列：目标组 + 周期流 + 流列表 + 密钥面板 */}
            <section className="flex min-h-0 flex-col bg-background xl:overflow-hidden">
              <div className="shrink-0 border-b border-border/60">
                <TargetGroupPanel />
              </div>
              <div className="shrink-0 border-b border-border/60">
                <StreamPatternPanel />
              </div>
              <div className="min-h-0 flex-1">
                <FlowList />
              </div>
              <div className="shrink-0 border-t border-border/60">
                <KeyPanel />
              </div>
            </section>
            {/* 中列：异常表 / 事件时间线 / 资源利用率 / 解密明文 / 时序图 五视图 */}
            <section className="flex min-h-0 flex-col bg-background xl:overflow-hidden">
              <div className="flex shrink-0 items-center gap-1 border-b border-border/60 bg-card/40 px-3 py-1.5">
                {([
                    ['anomaly', '异常事件', ShieldAlert],
                    ['events', '事件时间线', GitBranch],
                    ['sequence', '时序分布', GitCommitHorizontal],
                    ['utilization', 'AP 资源利用率', GaugeCircle],
                    ['decrypted', '解密明文', KeyRound],
                  ] as const).map(([k, label, Icon]) => (
                  <button
                    key={k}
                    onClick={() => setView(k)}
                    className={`flex items-center gap-1.5 rounded px-2.5 py-1 text-[11.5px] font-medium transition-colors duration-150 ${
                      view === k ? 'bg-primary/15 text-primary ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
                    }`}
                  >
                    <Icon size={13} /> {label}
                  </button>
                ))}
              </div>
              {view === 'anomaly' ? (
                <>
                  <AnomalyTable />
                  <BatchExportBar />
                </>
              ) : view === 'events' ? (
                <EventTimeline />
              ) : view === 'sequence' ? (
                <TimeSequenceView />
              ) : view === 'utilization' ? (
                <ApUtilizationPanel />
              ) : (
                <DecryptedViewer />
              )}
            </section>
            <section className="min-h-0 bg-background xl:overflow-hidden">
              <ContextInspector />
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
