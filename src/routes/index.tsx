// ============ pcap 分析工作台首页装配 ============
import { useEffect, useState } from 'react';
import { createFileRoute } from '@tanstack/react-router';
import { Activity, FileDiff, GaugeCircle, GitBranch, GitCommitHorizontal, KeyRound, RadioTower, ShieldAlert, UploadCloud, Waves } from 'lucide-react';
import { AnalysisProvider, useAnalysis, loadDemo, loadDemoScenario, loadGiantVirtual, loadFolder, loadPcapUrl } from '@/lib/analysis-store';
import { buildSamplePcap } from '@/lib/sample-data';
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
import { ParseErrorBanner } from '@/components/ParseErrorBanner';
import { TimeSequenceView } from '@/components/TimeSequenceView';
import { ApOverviewPanel } from '@/components/ApOverviewPanel';
import { TargetGroupPanel } from '@/components/TargetGroupPanel';
import { StreamPatternPanel } from '@/components/StreamPatternPanel';
import { SourceFilesPanel } from '@/components/SourceFilesPanel';
import { EventTimeline } from '@/components/EventTimeline';
import { ResizablePane } from '@/components/ResizablePane';
import { ComparePanel } from '@/components/ComparePanel';
import { BssScanPanel } from '@/components/BssScanPanel';

const autoDemo = typeof window!=='undefined' && new URLSearchParams(window.location.search).get('autoDemo')==='1' || new URLSearchParams(window.location.search).get('demo')!==null;

export const Route = createFileRoute('/')({ component: Workbench });

const LINKTYPE_LABEL: Record<number, string> = {
  0: 'IEEE 802.11', 1: 'Ethernet', 105: '802.11 Radiotap+AVS', 119: 'Prism (802.11)', 127: 'Radiotap (802.11)', 147: 'Prism (旧值)',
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
      <span className="font-hex max-w-[200px] truncate text-[12px] font-semibold text-foreground xl:max-w-[300px]" title={value}>
        {value}
      </span>
    </div>
  );
}

type CenterView = 'anomaly' | 'events' | 'utilization' | 'decrypted' | 'sequence' | 'compare' | 'bss';

/**
 * 视觉审计用：合成 3 个时间上首尾相接的 pcap，模拟「用户传入文件夹」的多文件会话。
 * 文件名带序号，验证按文件名自然序 + tsMs 归并后的时间线拼接效果。
 */
function buildAuditFolderFiles(): File[] {
  const mk = (name: string, buf: ArrayBuffer) => new File([buf], name, { type: 'application/vnd.tcpdump.pcap' });
  return [
    mk('capture_01.pcap', buildSamplePcap()),
    mk('capture_02.pcap', buildSamplePcap()),
    mk('capture_03.pcap', buildSamplePcap()),
  ];
}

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
    return v === 'utilization' || v === 'decrypted' || v === 'sequence' || v === 'events' || v === 'compare' || v === 'bss' ? v : 'anomaly';
  });
  // 记录「地址里本来就有 view=」的深链意图：URL 写回 effect 之后每个会话都会有 view 参数，
  // 若按实时查询串判断，普通打开也会被强行跳到中列、跳过左栏。
  const [deepLinkView] = useState(
    () => typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('view'),
  );
  const s = state.summary;
  const dec = state.decryption;

  // 验收辅助：?autoDemo=1 时自动载入演示抓包；?sel=<异常ID> 自动选中该异常点（复现点击行→检查器渲染路径）
  // ?giant=1 走虚拟大文件流式索引链路；?folder=1 走文件夹多 pcap 时间线拼接链路（均为视觉审计入口）
  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    const dm = q.get('demo');
    // ?pcapUrl=<抓包直链>：把线上/同源抓包直接灌进工作台，便于复现真实数据问题与分享现场
    const pcapUrl = q.get('pcapUrl');
    if (pcapUrl) { void loadPcapUrl(pcapUrl, dispatch); return; }
    if (q.get('giant') === '1') {
      void loadGiantVirtual(dispatch, 1);
      return;
    }
    if (q.get('folder') === '1') {
      void loadFolder(buildAuditFolderFiles(), dispatch);
      return;
    }
    if (dm) loadDemoScenario(dm, dispatch, q.get('sel') ?? undefined); else if (autoDemo) loadDemo(dispatch, q.get('sel') ?? undefined);
  }, [dispatch]);

  // 窄屏（<xl）为单列堆叠，中列在左列四段之后：带 ?view= 的分享链接要直接落到该视图，
  // 否则打开后仍停在 AP 总览/流列表，看不到地址里指定的视图。
  useEffect(() => {
    if (!s || typeof window === 'undefined' || window.innerWidth >= 1280) return;
    if (!deepLinkView) return;
    const el = document.getElementById('center-view');
    if (!el) return;
    requestAnimationFrame(() => el.scrollIntoView({ block: 'start' }));
    if (import.meta.env.DEV) console.log(`[router] 窄屏深链定位到中列视图 view=${view}`);
  }, [s, view]);

  // URL 分享态：view / sel / filter 变化时静默写回查询串，便于复制地址还原现场
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const q = new URLSearchParams(window.location.search);
    q.set('view', view);
    // 解析完成前不改写 sel：自动载入（?demo=…&sel=A3）靠地址栏参数在 runAnalyze 完成、
    // SELECT_ANOMALY 派发之后才生效；此前按 selectedAnomalyId=null 删除，参数会在
    // 页面刚打开时就被抹掉，自动选中永远选不中
    if (state.summary) {
      if (state.selectedAnomalyId) q.set('sel', state.selectedAnomalyId); else q.delete('sel');
    }
    const f = q.get('filter');
    if (!f) q.delete('filter');
    window.history.replaceState(null, '', `${window.location.pathname}?${q.toString()}`);
  }, [view, state.selectedAnomalyId, state.summary]);

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-background text-foreground">
      {/* 顶栏 */}
      {/* 顶栏必须建立独立层叠上下文（relative + z-40）：否则 main 内后出现的 relative 元素
          （如 DropZone 虚线框）会盖住顶栏下拉面板（WPA2 解密 / 结果输出目录） */}
      <header className="relative z-40 flex shrink-0 items-center gap-3 border-b border-border/70 bg-sidebar/80 px-4 py-2.5 backdrop-blur-md">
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
        {/* 顶栏右侧：WPA2 解密入口（解析后默认收起，点击展开配置）+ 结果输出目录设置 */}
        <div className={`${s ? 'ml-auto' : ''} flex items-center gap-2`}>
          <KeyPanel />
          <BackupSettings />
        </div>
      </header>

      {/* 解析失败横幅：常驻工作台层，已有会话时拖入损坏文件也能看到失败原因 */}
      <ParseErrorBanner />

      {/* 解析诊断（仅当存在跳过帧/错误聚合/警告时出现） */}
      <ParseDiagnostics />

      {/* 主体 */}
      {/* 窄屏（<xl）允许纵向滚动，避免左栏四段被裁；xl 及以上锁定视口高度由各列内部滚动 */}
      <main className="min-h-0 flex-1 overflow-y-auto xl:overflow-hidden">
        {!s ? (
          <DropZone />
        ) : (
          <div className="grid min-h-full grid-cols-1 gap-px bg-border/40 xl:h-full xl:min-h-0 xl:grid-cols-[auto_minmax(0,1fr)_420px] xl:overflow-hidden">
            {/* 左列：AP 网络总览 → 目标组 → 周期流 → 流列表（宽度可拖拽调整，双击复位）；密钥配置已移至顶栏 */}
            <ResizablePane storageKey="packetscope-left-col" initial={300} min={220} max={560} className="flex-col bg-background xl:overflow-hidden">
              {/* 窄屏（<xl）下整列按内容自然高度展开并随外层滚动，避免固定 max-height 把流列表挤出可视区；
                  xl 及以上左列锁定视口高度，流列表吃掉剩余空间 */}
              {/* xl 下必须显式 h-full：父级 overflow-hidden 的包裹层是块级 div 不是 flex 容器，
                  原先的 xl:flex-1 不生效，导致 section 只按内容收缩、流列表吃不到剩余高度 */}
              <section className="flex min-h-0 flex-col xl:h-full">
                {/* 上方四个区块统一走 CollapsibleSection：标题行常驻、内容默认收起（状态持久化），
                    多 STA 时不再把下方流列表挤出可视区；展开时各自限高内部滚动 */}
                <div className="shrink-0 border-b border-border/60">
                  <ApOverviewPanel />
                </div>
                <div className="shrink-0 border-b border-border/60">
                  <TargetGroupPanel />
                </div>
                {/* 多文件会话才渲染：组件在单文件会话下返回 null，包裹层若常驻会留下一条悬空分割线 */}
                {(state.summary?.sources?.length ?? 0) > 0 && (
                  <div className="shrink-0 border-b border-border/60">
                    <SourceFilesPanel />
                  </div>
                )}
                <div className="shrink-0 border-b border-border/60">
                  <StreamPatternPanel />
                </div>
                <div className="min-h-[320px] xl:min-h-[180px] xl:flex-1">
                  <FlowList />
                </div>
              </section>
            </ResizablePane>
            {/* 中列：异常表 / 事件时间线 / 资源利用率 / 解密明文 / 时序图 五视图
                xl 及以上必须给确定高度（h-full）：否则 flex 子项按内容收缩，
                异常表滚动容器会被压到几十像素高、行溢出到批量导出条上 */}
            <section id="center-view" className="flex min-h-0 min-w-0 flex-col bg-background xl:h-full xl:overflow-hidden">
              <div className="flex shrink-0 items-center gap-1 border-b border-border/60 bg-card/40 px-3 py-1.5">
                {([
                    ['anomaly', '异常事件', ShieldAlert],
                    ['events', '事件时间线', GitBranch],
                    ['sequence', '时序分布', GitCommitHorizontal],
                    ['utilization', 'AP 资源利用率', GaugeCircle],
                    ['decrypted', '解密明文', KeyRound],
                    ['compare', '双抓包对比', FileDiff],
                    ['bss', 'BSS 扫描', RadioTower],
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
              ) : view === 'bss' ? (
                <BssScanPanel />
              ) : view === 'compare' ? (
                <ComparePanel />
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
