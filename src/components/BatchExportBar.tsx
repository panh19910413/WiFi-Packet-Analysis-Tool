// ============ 批量导出：全部异常点上下文 → 小 pcap 打包 ZIP ============
import { useMemo, useState } from 'react';
import { Archive, CheckCircle2, Loader2, PackageOpen } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { buildSubPcap, buildZip, downloadBlob } from '@/lib/pcap-export';
import { STATUS_GROUPS, type AnomalyPoint, type FrameStatus, type PcapFrame } from '@/types/pcap';

type Phase = 'idle' | 'working' | 'done';
type GroupKey = keyof typeof STATUS_GROUPS;

const GROUP_LABEL: Record<GroupKey, string> = { radio: '空口层', mgmt: '管理/认证', transport: '传输层', app: '应用层' };

const shortMac = (m: string) => m.replace(/:/g, '').slice(-6).toUpperCase();

/** 从帧列表构建单个异常点的上下文子 pcap */
function contextFrames(frames: PcapFrame[], a: AnomalyPoint): PcapFrame[] {
  return frames.filter((f) => f.index >= a.contextStart && f.index <= a.contextEnd);
}

export function BatchExportBar() {
  const { state } = useAnalysis();
  const [phase, setPhase] = useState<Phase>('idle');
  const [backupCount, setBackupCount] = useState(0);
  const [groups, setGroups] = useState<Set<GroupKey>>(new Set(['radio', 'mgmt', 'transport', 'app']));

  const anomalies = state.summary?.anomalies ?? [];
  const selected = useMemo(
    () => anomalies.filter((a) => groups.has(GROUPS_OF[a.type] ?? 'transport')),
    [anomalies, groups],
  );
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
      const entries = selected.map((a) => {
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
      setBackupCount(selected.length);
      setPhase('done');
    } catch {
      setPhase('idle');
    }
  }

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-border/70 bg-card/70 px-3 py-2">
      <div className="grid size-7 place-items-center rounded bg-primary/12 ring-1 ring-primary/35">
        <Archive size={14} className="text-primary" />
      </div>
      <div className="min-w-0 flex-1">
        <p className="truncate text-[12px] font-semibold leading-tight">异常上下文批量备份</p>
        <p className="text-[10.5px] leading-tight text-muted-foreground">
          共 {anomalies.length} 个异常点 · 已选 {selected.length} 个生成 ±{Math.max(1, Math.round((anomalies[0]?.contextEnd ?? 11) - (anomalies[0]?.contextStart ?? 1)) / 2)} 帧窗口的小 pcap，打包 ZIP
        </p>
      </div>
      {/* 按协议层分组过滤 */}
      <div className="flex items-center gap-1">
        {(Object.keys(GROUP_LABEL) as GroupKey[]).map((g) => (
          <button
            key={g}
            onClick={() =>
              setGroups((prev) => {
                const n = new Set(prev);
                if (n.has(g)) n.delete(g); else n.add(g);
                return n.size ? n : prev;
              })
            }
            className={`rounded px-1.5 py-0.5 text-[10.5px] transition-colors duration-150 ${
              groups.has(g) ? 'bg-primary/15 text-primary ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-secondary'
            }`}
          >
            {GROUP_LABEL[g]}
          </button>
        ))}
      </div>
      {phase === 'done' && (
        <span className="flex items-center gap-1 text-[11px] font-medium text-emerald-400">
          <CheckCircle2 size={13} /> 已备份 {backupCount} 个窗口
        </span>
      )}
      <button
        onClick={exportAll}
        disabled={phase === 'working' || selected.length === 0}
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

/** 状态 → 所属分组（与 STATUS_GROUPS 保持一致的反向映射） */
const GROUPS_OF: Partial<Record<FrameStatus, GroupKey>> = (() => {
  const m: Partial<Record<FrameStatus, GroupKey>> = {};
  (Object.keys(STATUS_GROUPS) as GroupKey[]).forEach((g) => STATUS_GROUPS[g].forEach((s) => (m[s] = g)));
  return m;
})();
