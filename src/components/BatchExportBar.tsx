// ============ 批量导出：全部异常点上下文 → 小 pcap 打包 ZIP ============
import { useMemo, useState } from 'react';
import { Archive, CheckCircle2, Loader2, PackageOpen } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { buildSubPcap, buildZip, downloadBlob } from '@/lib/pcap-export';
import type { AnomalyPoint, PcapFrame } from '@/types/pcap';

type Phase = 'idle' | 'working' | 'done';

const shortMac = (m: string) => m.replace(/:/g, '').slice(-6).toUpperCase();

/** 从帧列表构建单个异常点的上下文子 pcap */
function contextFrames(frames: PcapFrame[], a: AnomalyPoint): PcapFrame[] {
  return frames.filter((f) => f.index >= a.contextStart && f.index <= a.contextEnd);
}

export function BatchExportBar() {
  const { state } = useAnalysis();
  const [phase, setPhase] = useState<Phase>('idle');
  const [backupCount, setBackupCount] = useState(0);

  const anomalies = state.summary?.anomalies ?? [];
  const flowLabel = useMemo(() => {
    const map = new Map<string, string>();
    for (const fl of state.summary?.flows ?? []) {
      map.set(fl.id, `${shortMac(fl.staMac)}→${shortMac(fl.apMac)}`);
    }
    return map;
  }, [state.summary]);

  if (!state.summary) return null;

  async function exportAll() {
    if (!state.source || !state.summary) return;
    setPhase('working');
    // 让出主线程，避免大文件同步打包卡 UI
    await new Promise((r) => setTimeout(r, 30));
    try {
      const linktype = state.summary.linktype;
      const entries = anomalies.map((a) => {
        const list = contextFrames(state.frames, a);
        const blob = buildSubPcap(state.source!, linktype, list);
        const name = `ctx_${a.id}_${flowLabel.get(a.flowId) ?? 'global'}_f${a.contextStart}-${a.contextEnd}.pcap`;
        return { name, blob };
      });
      // 读取每个 blob 为字节（arrayBuffer 兼容性优于 array）
      const resolved = await Promise.all(
        entries.map(async (e) => ({ name: e.name, data: new Uint8Array(await e.blob.arrayBuffer()) })),
      );
      const zip = buildZip(resolved);
      const base = state.summary.fileName.replace(/\.(pcap|pcapng|cap)$/i, '');
      downloadBlob(zip, `${base}_anomaly_contexts.zip`);
      setBackupCount(anomalies.length);
      setPhase('done');
    } catch {
      setPhase('idle');
    }
  }

  return (
    <div className="flex shrink-0 items-center gap-3 border-t border-border/70 bg-card/70 px-3 py-2">
      <div className="grid size-7 place-items-center rounded bg-primary/12 ring-1 ring-primary/35">
        <Archive size={14} className="text-primary" />
      </div>
      <div className="min-w-0 flex-1">
        <p className="truncate text-[12px] font-semibold leading-tight">异常上下文批量备份</p>
        <p className="text-[10.5px] leading-tight text-muted-foreground">
          共 {anomalies.length} 个异常点 · 每个生成 ±{Math.max(1, Math.round((anomalies[0]?.contextEnd ?? 11) - (anomalies[0]?.contextStart ?? 1)) / 2)} 帧窗口的小 pcap，打包 ZIP
        </p>
      </div>
      {phase === 'done' && (
        <span className="flex items-center gap-1 text-[11px] font-medium text-emerald-400">
          <CheckCircle2 size={13} /> 已备份 {backupCount} 个窗口
        </span>
      )}
      <button
        onClick={exportAll}
        disabled={phase === 'working' || anomalies.length === 0}
        className="flex items-center gap-1.5 rounded border border-primary/50 bg-primary/15 px-3 py-1.5 text-[12px] font-semibold text-primary transition-colors duration-200 hover:bg-primary/25 disabled:cursor-not-allowed disabled:opacity-40"
      >
        {phase === 'working' ? (
          <>
            <Loader2 size={13} className="animate-spin" /> 打包中…
          </>
        ) : (
          <>
            <PackageOpen size={13} /> 导出全部 ZIP
          </>
        )}
      </button>
    </div>
  );
}
