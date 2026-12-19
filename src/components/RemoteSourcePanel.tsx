// ============ 远端抓包源配置面板：多套配置增删改 + 一键分析 + 拉取记录 ============
import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Check, Clock, CloudDownload, Loader2, Plus, Server, Trash2, X } from 'lucide-react';
import {
  appendRemoteHistory, buildRemoteUrl, clearRemoteHistory, fileNameOf, loadRemoteHistory,
  loadRemoteSources, newSourceId, saveRemoteSources, validateSource,
  type RemoteHistoryEntry, type RemoteSource,
} from '@/lib/remote-source';
import { verifyRemotePcap, makeRemoteHandle } from '@/lib/remote-fetch';
import { parseFileStreaming, useAnalysis } from '@/lib/analysis-store';
import { setSessionRemoteUrl } from '@/lib/session-store';

function fmtBytes(n: number): string {
  if (!n) return '未知';
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  return Math.round(n / 1024) + ' KB';
}

function fmtTime(ms: number): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const EMPTY: RemoteSource = { id: '', label: '', baseUrl: '', path: '', note: '' };

export function RemoteSourcePanel() {
  const { state, dispatch } = useAnalysis();
  const [sources, setSources] = useState<RemoteSource[]>([]);
  const [history, setHistory] = useState<RemoteHistoryEntry[]>([]);
  const [draft, setDraft] = useState<RemoteSource>(EMPTY);
  const [editing, setEditing] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [progress, setProgress] = useState<{ name: string; bytesRead: number; totalBytes: number; frames: number } | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  // 拉取结束后读取最新分析结果（帧数/异常点数）写入记录
  const stateRef = useRef(state);
  stateRef.current = state;

  useEffect(() => {
    void loadRemoteSources().then(setSources);
    void loadRemoteHistory().then(setHistory);
  }, []);

  async function persist(next: RemoteSource[]) {
    setSources(next);
    await saveRemoteSources(next);
  }

  async function onSave() {
    const bad = validateSource(draft);
    if (bad) { setErr(bad); return; }
    setErr(null);
    const item: RemoteSource = { ...draft, id: draft.id || newSourceId() };
    const next = draft.id ? sources.map((s) => (s.id === draft.id ? item : s)) : [...sources, item];
    await persist(next);
    setDraft(EMPTY);
    setEditing(false);
  }

  async function onDelete(id: string) {
    await persist(sources.filter((s) => s.id !== id));
    if (draft.id === id) { setDraft(EMPTY); setEditing(false); }
  }

  async function onAnalyze(src: RemoteSource) {
    const url = buildRemoteUrl(src.baseUrl, src.path);
    const name = fileNameOf(url);
    // 登记远端来源：会话快照据此走「重新拉取即可完整还原」，而不是退化成结论快照
    setSessionRemoteUrl(url);
    const ac = new AbortController();
    abortRef.current = ac;
    setBusyId(src.id);
    setErr(null);
    setProgress({ name, bytesRead: 0, totalBytes: 0, frames: 0 });
    try {
      const size = await verifyRemotePcap(url, ac.signal);
      setProgress({ name, bytesRead: 0, totalBytes: size, frames: 0 });
      const handle = makeRemoteHandle(url, size, ac.signal);
      await parseFileStreaming(handle, name, size, dispatch, (p) => setProgress({ name, ...p }), ac.signal);
      await persist(sources.map((s) => (s.id === src.id ? { ...s, lastUsedAt: Date.now() } : s)));
      // 分析结果由 store 异步回写，这里取最新快照记录帧数与异常点数
      const snap = stateRef.current.summary;
      setHistory(await appendRemoteHistory({
        id: `rh_${Date.now().toString(36)}`, sourceId: src.id, label: src.label || name,
        url, fileName: name, size, at: Date.now(), ok: true,
        frames: snap?.totalFrames, anomalies: snap?.anomalies.length,
      }));
    } catch (e) {
      const msg = e instanceof DOMException && e.name === 'AbortError'
        ? '已取消拉取'
        : e instanceof Error ? e.message : String(e);
      setErr(msg);
      setHistory(await appendRemoteHistory({
        id: `rh_${Date.now().toString(36)}`, sourceId: src.id, label: src.label || name,
        url, fileName: name, size: 0, at: Date.now(), ok: false, error: msg,
      }));
    } finally {
      abortRef.current = null;
      setBusyId(null);
      setProgress(null);
    }
  }

  const pct = progress && progress.totalBytes
    ? Math.min(100, Math.round((progress.bytesRead / progress.totalBytes) * 100)) : 0;

  return (
    <div className="w-full rounded-lg border border-border/60 bg-card/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Server size={14} className="text-primary" />
          <h3 className="text-[12.5px] font-semibold text-foreground">远端抓包源</h3>
          <span className="text-[10.5px] text-muted-foreground">HTTP 直链 · 无需拖文件</span>
        </div>
        <button
          type="button"
          onClick={() => { setDraft(EMPTY); setEditing(true); setErr(null); }}
          className="inline-flex items-center gap-1 rounded border border-border/60 px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
        >
          <Plus size={11} /> 新增
        </button>
      </div>

      {/* 配置表单 */}
      {editing && (
        <div className="mb-3 space-y-2 rounded border border-primary/30 bg-primary/5 p-3">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              value={draft.label}
              onChange={(e) => setDraft({ ...draft, label: e.target.value })}
              placeholder="名称，如 实验室抓包机"
              className="rounded border border-border/60 bg-background px-2 py-1.5 text-[11.5px] text-foreground placeholder:text-muted-foreground/60 focus:border-primary/60 focus:outline-none"
            />
            <input
              value={draft.baseUrl}
              onChange={(e) => setDraft({ ...draft, baseUrl: e.target.value })}
              placeholder="服务器地址 http://10.0.0.20:8080"
              className="rounded border border-border/60 bg-background px-2 py-1.5 font-hex text-[11.5px] text-foreground placeholder:text-muted-foreground/60 focus:border-primary/60 focus:outline-none"
            />
          </div>
          <input
            value={draft.path}
            onChange={(e) => setDraft({ ...draft, path: e.target.value })}
            placeholder="抓包文件路径 captures/2026-12-17.pcap"
            className="w-full rounded border border-border/60 bg-background px-2 py-1.5 font-hex text-[11.5px] text-foreground placeholder:text-muted-foreground/60 focus:border-primary/60 focus:outline-none"
          />
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onSave}
              className="inline-flex items-center gap-1 rounded bg-primary/20 px-3 py-1 text-[11.5px] font-medium text-primary ring-1 ring-primary/40 transition-colors hover:bg-primary/30"
            >
              <Check size={11} /> 保存
            </button>
            <button
              type="button"
              onClick={() => { setEditing(false); setDraft(EMPTY); setErr(null); }}
              className="inline-flex items-center gap-1 rounded border border-border/60 px-3 py-1 text-[11.5px] text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
            >
              <X size={11} /> 取消
            </button>
          </div>
        </div>
      )}

      {err && (
        <div className="mb-3 flex items-start gap-2 rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-[11.5px] text-red-300">
          <AlertTriangle size={13} className="mt-0.5 shrink-0 text-red-400" />
          <span>{err}</span>
        </div>
      )}

      {/* 配置列表 */}
      {sources.length === 0 && !editing ? (
        <p className="rounded border border-dashed border-border/60 px-3 py-4 text-center text-[11.5px] text-muted-foreground">
          还没有配置远端抓包源。在抓包服务器上以静态文件服务暴露 pcap 目录后，点「新增」填入地址即可一键分析。
        </p>
      ) : (
        <ul className="space-y-1.5">
          {sources.map((s) => (
            <li key={s.id} className="flex items-center gap-2 rounded border border-border/50 bg-background/60 px-2.5 py-1.5">
              <div className="min-w-0 flex-1">
                <p className="truncate text-[11.5px] font-medium text-foreground">{s.label || fileNameOf(buildRemoteUrl(s.baseUrl, s.path))}</p>
                <p className="truncate font-hex text-[10.5px] text-muted-foreground">{buildRemoteUrl(s.baseUrl, s.path)}</p>
              </div>
              <button
                type="button"
                disabled={!!busyId}
                onClick={() => onAnalyze(s)}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-primary/50 bg-primary/10 px-2 py-1 text-[11px] font-medium text-primary transition-colors hover:bg-primary/20 disabled:opacity-40"
              >
                {busyId === s.id ? <Loader2 size={11} className="animate-spin" /> : <CloudDownload size={11} />}
                分析
              </button>
              <button
                type="button"
                onClick={() => { setDraft(s); setEditing(true); setErr(null); }}
                className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
                title="编辑"
              >
                <Server size={11} />
              </button>
              <button
                type="button"
                onClick={() => onDelete(s.id)}
                className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-red-500/15 hover:text-red-400"
                title="删除"
              >
                <Trash2 size={11} />
              </button>
            </li>
          ))}
        </ul>
      )}

      {/* 拉取进度 */}
      {progress && (
        <div className="mt-3 rounded border border-primary/30 bg-primary/5 px-3 py-2">
          <div className="mb-1 flex items-center justify-between text-[10.5px] text-muted-foreground">
            <span className="truncate pr-2">{progress.name}</span>
            <span className="font-hex shrink-0">
              {fmtBytes(progress.bytesRead)} / {fmtBytes(progress.totalBytes)} · {progress.frames.toLocaleString()} 帧
            </span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-secondary">
            <div className="h-full rounded-full bg-primary transition-[width] duration-200" style={{ width: `${pct}%` }} />
          </div>
          <button
            type="button"
            onClick={() => abortRef.current?.abort()}
            className="mt-1.5 inline-flex items-center gap-1 text-[10.5px] text-muted-foreground transition-colors hover:text-foreground"
          >
            <X size={10} /> 取消
          </button>
        </div>
      )}

      {/* 拉取记录 */}
      {history.length > 0 && (
        <div className="mt-3 border-t border-border/50 pt-2.5">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="flex items-center gap-1 text-[11px] font-medium text-muted-foreground">
              <Clock size={11} /> 拉取记录
            </span>
            <button
              type="button"
              onClick={async () => { await clearRemoteHistory(); setHistory([]); }}
              className="text-[10.5px] text-muted-foreground transition-colors hover:text-red-400"
            >
              清空
            </button>
          </div>
          <ul className="max-h-32 space-y-1 overflow-y-auto">
            {history.slice(0, 10).map((h) => (
              <li key={h.id} className="flex items-center gap-2 text-[10.5px]">
                <span className={h.ok ? 'text-emerald-400' : 'text-red-400'}>{h.ok ? '✓' : '✕'}</span>
                <span className="min-w-0 flex-1 truncate text-foreground/80">{h.fileName}</span>
                {h.ok && h.frames != null && (
                  <span className="font-hex shrink-0 text-muted-foreground">
                    {h.frames.toLocaleString()} 帧{h.anomalies != null ? ` · ${h.anomalies} 异常` : ''}
                  </span>
                )}
                <span className="font-hex shrink-0 text-muted-foreground">{fmtBytes(h.size)}</span>
                <span className="shrink-0 text-muted-foreground">{fmtTime(h.at)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
