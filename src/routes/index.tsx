// ============ pcap 分析工作台首页装配 ============
import { createFileRoute } from '@tanstack/react-router';
import { Activity, RadioTower, ShieldAlert, UploadCloud, Waves } from 'lucide-react';
import { AnalysisProvider, useAnalysis } from '@/lib/analysis-store';
import { DropZone } from '@/components/DropZone';
import { FlowList } from '@/components/FlowList';
import { AnomalyTable } from '@/components/AnomalyTable';
import { ContextInspector } from '@/components/ContextInspector';
import { BatchExportBar } from '@/components/BatchExportBar';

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

function Workbench() {
  return (
    <AnalysisProvider>
      <WorkbenchInner />
    </AnalysisProvider>
  );
}

function WorkbenchInner() {
  const { state } = useAnalysis();
  const s = state.summary;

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
            <p className="text-[10px] leading-tight text-muted-foreground">Wi-Fi STA↔AP 流分析工作台 · 本地解析</p>
          </div>
        </div>
        {s && (
          <div className="ml-4 hidden items-center gap-2 lg:flex">
            <StatChip Icon={RadioTower} label="文件" value={`${s.fileName} · ${fmtBytes(s.fileSize)}`} />
            <StatChip Icon={Activity} label="帧数" value={String(s.totalFrames)} />
            <StatChip Icon={Waves} label="链路层" value={LINKTYPE_LABEL[s.linktype] ?? `linktype ${s.linktype}`} />
            <StatChip
              Icon={ShieldAlert}
              label="异常点"
              value={String(s.anomalies.length)}
              tone={s.anomalies.length ? 'text-red-400' : 'text-emerald-400'}
            />
          </div>
        )}
        {!s && (
          <div className="ml-auto hidden items-center gap-1.5 text-[11px] text-muted-foreground md:flex">
            <UploadCloud size={13} /> 拖入 .pcap / .pcapng 即可分析，数据不出本机
          </div>
        )}
      </header>

      {/* 主体 */}
      <main className="min-h-0 flex-1 overflow-hidden">
        {!s ? (
          <DropZone />
        ) : (
          <div className="grid h-full min-h-0 grid-cols-1 gap-px overflow-y-auto bg-border/40 xl:grid-cols-[300px_minmax(0,1fr)_420px] xl:overflow-hidden">
            <section className="min-h-0 bg-background xl:overflow-hidden">
              <FlowList />
            </section>
            <section className="flex min-h-0 flex-col bg-background xl:overflow-hidden">
              <AnomalyTable />
              <BatchExportBar />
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
