// ============ 上次分析提示条：关掉页面再打开，一键接着看 ============
// 只在「没有会话」的空态显示。远端/句柄来源可完整还原；本地普通文件只能恢复结论，
// 文案必须说清差别，不能让用户以为协议树也能点开。
import { useEffect, useState } from 'react';
import { History, Loader2, RotateCcw, X } from 'lucide-react';
import { toast } from 'sonner';
import { useAnalysis } from '@/lib/analysis-store';
import { restoreSession } from '@/lib/session-restore';
import { clearSession, freshnessText, loadSession, sourceText, type SessionSnapshot } from '@/lib/session-store';

function fmtBytes(n: number): string {
  if (n >= 1073741824) return `${(n / 1073741824).toFixed(1)} GB`;
  if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

export function ResumeBanner() {
  const { state, dispatch } = useAnalysis();
  const [snap, setSnap] = useState<SessionSnapshot | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    // 已有会话时不打扰；解析中也不提示（避免和 PARSE_ERROR 叠加）
    if (state.summary || state.parsing) { setSnap(null); return; }
    let cancelled = false;
    void loadSession().then((s) => { if (!cancelled) setSnap(s); });
    return () => { cancelled = true; };
  }, [state.summary, state.parsing]);

  if (!snap) return null;

  const onResume = () => {
    setBusy(true);
    void (async () => {
      try {
        const r = await restoreSession(snap, dispatch);
        toast.success(r === 'full' ? '已恢复上次分析' : '已恢复上次结论', {
          description: r === 'full'
            ? '帧、解密与协议树均已重新载入'
            : '本地文件无法重读：结论、事件与报告可用；逐帧复核请重新拖入同一文件',
        });
      } catch (e) {
        toast.error('恢复会话失败', { description: e instanceof Error ? e.message : String(e) });
      } finally {
        setBusy(false);
      }
    })();
  };

  const onDismiss = () => {
    void clearSession();
    setSnap(null);
    toast.info('已忽略上次分析记录');
  };

  return (
    <div className="w-full max-w-xl rounded-lg border border-primary/40 bg-primary/8 px-3.5 py-2.5">
      <div className="flex items-start gap-2.5">
        <History size={15} className="mt-0.5 shrink-0 text-primary" />
        <div className="min-w-0 flex-1">
          <p className="truncate text-[12.5px] font-semibold text-foreground">
            继续上次分析：{snap.name}
          </p>
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            {freshnessText(snap.savedAt)} · {snap.totalFrames.toLocaleString()} 帧 · {fmtBytes(snap.size)} · {sourceText(snap.source)}
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={onResume}
          className="flex shrink-0 items-center gap-1.5 rounded border border-primary/50 bg-primary/15 px-2.5 py-1 text-[11.5px] font-semibold text-primary transition-colors duration-150 hover:bg-primary/25 disabled:opacity-50"
        >
          {busy ? <Loader2 size={12} className="animate-spin" /> : <RotateCcw size={12} />}
          {busy ? '恢复中…' : '继续'}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={onDismiss}
          title="不再提示，清除这条记录"
          aria-label="忽略上次分析"
          className="shrink-0 rounded p-1 text-muted-foreground transition-colors duration-150 hover:bg-secondary hover:text-foreground disabled:opacity-50"
        >
          <X size={13} />
        </button>
      </div>
    </div>
  );
}
