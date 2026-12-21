// ============ pcap 文件拖拽上传区（含解析动画/错误提示/演示数据/demo 场景库/大文件流式打开）============
import { useRef, useState } from 'react';
import { AlertTriangle, BookOpenCheck, Download, FileSearch, FolderOpen, HardDriveDownload, DatabaseZap, Info, Server, UploadCloud, XCircle } from 'lucide-react';
import { parseFile, loadDemo, downloadDemoPcap, loadDemoScenario, downloadDemoScenarioPcap, loadGiantVirtual, loadFolder, useAnalysis } from '@/lib/analysis-store';
import { STREAM_THRESHOLD } from '@/lib/pcap-index';
import { parseFileStreaming } from '@/lib/analysis-store';
import { folderNameFromFiles, pickPcapFolder } from '@/lib/folder-picker';
import { DemoLibraryPanel } from './DemoLibraryPanel';
import { RemoteSourcePanel } from './RemoteSourcePanel';
import { ResumeBanner } from './ResumeBanner';
import { setSessionRemoteUrl } from '@/lib/session-store';

const ACCEPT_EXT = ['.pcap', '.pcapng', '.cap', '.dmp'];

/** 字节数 → 可读大小 */
function fmtBytes(n: number): string {
  if (n >= 1099511627776) return (n / 1099511627776).toFixed(1) + ' TB';
  if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  return Math.round(n / 1024) + ' KB';
}

export function DropZone() {
  const { state, dispatch } = useAnalysis();
  const inputRef = useRef<HTMLInputElement>(null);
  const dirRef = useRef<HTMLInputElement>(null);
  const [dragOver, setDragOver] = useState(false);
  const [showLib, setShowLib] = useState(false);
  // 远程源面板：?remote=1 时默认展开（视觉审计入口），也可由按钮切换
  const [showRemote, setShowRemote] = useState(
    () => typeof window !== 'undefined' && new URLSearchParams(window.location.search).get('remote') === '1',
  );
  // 流式扫描进度（bytesRead/totalBytes），非空即处于扫描中
  const [scan, setScan] = useState<{ name: string; bytesRead: number; totalBytes: number; frames: number } | null>(null);
  // 文件夹拼接进度（已解析 done/total 个文件）
  const [folder, setFolder] = useState<{ done: number; total: number; name: string; frames: number; bytesRead?: number; totalBytes?: number } | null>(null);
  // 系统目录选择框已弹出、等待用户决定
  const [picking, setPicking] = useState(false);
  // 回退通道的说明：系统选择器被拦截时必须告诉用户「为什么改成了上传框」，否则像是按钮坏了
  const [folderHint, setFolderHint] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  /** 文件夹入口：把目录下所有 pcap 按时间线拼接成一个会话 */
  const handleFolder = (files: FileList | File[] | null, folderName = '') => {
    const list = files ? Array.from(files) : [];
    // input 回退通道拿不到目录名，从未展开的 webkitRelativePath 里补（"captures/sub/a.pcap" → captures）
    const dirName = folderName || folderNameFromFiles(list);
    if (import.meta.env.DEV) console.log('[DropZone] handleFolder 收到文件数=', list.length, '目录=', dirName, '首个=', list[0]?.name);
    if (!list.length) return;
    // 本会话是本地文件来源：清掉可能残留的远端直链标记，否则会话快照会记成「可重新拉取」的远端源
    setSessionRemoteUrl(null);
    setFolderHint(null);
    const ac = new AbortController();
    abortRef.current = ac;
    // 超大目录会走字节级进度：先把总大小记下来，进度条才不会停在 0
    setFolder({ done: 0, total: list.length, name: dirName, frames: 0, bytesRead: 0, totalBytes: list.reduce((a, f) => a + f.size, 0) });
    void loadFolder(list, dispatch, (p) => setFolder({ ...p, name: dirName || p.name }), ac.signal)
      .finally(() => { abortRef.current = null; setFolder(null); });
  };

  /**
   * 「选择文件夹」按钮：优先弹系统级目录选择框——选中目录即完成，不必进目录里逐个挑文件。
   * 系统拒绝（嵌入式预览的安全策略、权限被拒）或浏览器不支持时，自动回退到 webkitdirectory input，
   * 并在按钮下方说明原因——否则点下去毫无反应，用户只会以为功能坏了。
   */
  const handlePickFolder = async () => {
    setPicking(true);
    setFolderHint(null);
    try {
      const r = await pickPcapFolder();
      if (import.meta.env.DEV) console.log('[DropZone] 目录选择结果=', r.status, r.status === 'picked' ? `${r.name} / ${r.files.length} 个抓包` : '');
      if (r.status === 'picked') {
        if (!r.files.length) {
          dispatch({ type: 'PARSE_ERROR', message: `文件夹「${r.name}」内没有 .pcap / .pcapng 抓包文件` });
          return;
        }
        handleFolder(r.files, r.name);
        return;
      }
      if (r.status === 'cancelled') return;
      // unsupported / blocked：都走 input 回退通道，并把原因写在按钮下方
      setFolderHint(
        r.status === 'unsupported'
          ? '当前浏览器不支持系统目录选择框，已切换为「选择目录」上传方式：在弹框里选中文件夹即可（支持子目录）'
          : `${r.reason}，已切换为「选择目录」上传方式：在弹框里选中文件夹即可`,
      );
      dirRef.current?.click();
    } catch (e) {
      // 选择器内部出现未预期异常（权限查询等）：必须让用户看到原因，不能像以前一样静默无反应
      const msg = e instanceof Error ? e.message : String(e);
      if (import.meta.env.DEV) console.warn('[DropZone] 目录选择失败', e);
      dispatch({ type: 'PARSE_ERROR', message: `选择文件夹失败：${msg}` });
    } finally {
      setPicking(false);
    }
  };

  const handleFiles = (files: FileList | null) => {
    // 拖入多个文件 = 文件夹拼接（浏览器拖拽目录时 dataTransfer.files 会展开为多个文件）
    if (files && files.length > 1) {
      handleFolder(files);
      return;
    }
    const file = files?.[0];
    if (!file) return;
    const ok = ACCEPT_EXT.some((e) => file.name.toLowerCase().endsWith(e));
    if (!ok) {
      dispatch({ type: 'PARSE_ERROR', message: '请选择 .pcap / .pcapng 抓包文件' });
      return;
    }
    setSessionRemoteUrl(null);
    // 超过阈值：整文件进内存必崩，自动改走流式索引。
    // 这里把 File 本身包成只读句柄即可：File.slice 在任意浏览器都支持随机读取，
    // 不必依赖 File System Access API。旧实现用 supportsStreaming()（showOpenFilePicker 存在性）
    // 当门槛，非 Chromium 或 http://<IP> 非安全上下文下整条流式入口被静默关闭，
    // 512MB 以上文件退回整载内存，直接卡死或 OOM。
    if (file.size > STREAM_THRESHOLD) {
      const ac = new AbortController();
      abortRef.current = ac;
      if (import.meta.env.DEV) {
        console.log('[DropZone] 大文件走流式索引', file.name, (file.size / 1073741824).toFixed(2) + ' GB');
      }
      setScan({ name: file.name, bytesRead: 0, totalBytes: file.size, frames: 0 });
      void parseFileStreaming({ getFile: async () => file }, file.name, file.size, dispatch, (p) => {
        setScan({ name: file.name, ...p });
      }, ac.signal).finally(() => { abortRef.current = null; setScan(null); });
      return;
    }
    void parseFile(file, dispatch);
  };

  const cancelScan = () => {
    abortRef.current?.abort();
  };

  /** 载入虚拟几十 GB 测试样本：零磁盘占用，走与真实大文件相同的流式扫描链路 */
  const handleLoadGiant = async (sizeGiB: number) => {
    const ac = new AbortController();
    abortRef.current = ac;
    setScan({ name: `virtual_${sizeGiB}gb.pcap（合成）`, bytesRead: 0, totalBytes: sizeGiB * 1073741824, frames: 0 });
    try {
      await loadGiantVirtual(dispatch, sizeGiB, (p) => setScan({ name: `virtual_${sizeGiB}gb.pcap（合成）`, ...p }), ac.signal);
    } finally {
      abortRef.current = null;
      setScan(null);
    }
  };

  const scanning = !!scan;
  const pct = scan && scan.totalBytes ? Math.min(100, Math.round((scan.bytesRead / scan.totalBytes) * 100)) : 0;
  // 有字节总量时按字节推进：34GB 目录里单个文件索引要几十秒，只看文件数进度条会长时间不动
  const folderPct = folder
    ? folder.totalBytes
      ? Math.min(100, Math.round(((folder.bytesRead ?? 0) / folder.totalBytes) * 100))
      : folder.total
        ? Math.round((folder.done / folder.total) * 100)
        : 0
    : 0;
  const busy = state.parsing || scanning || !!folder || picking;

  return (
    <div className="flex h-full min-h-0 flex-col items-center justify-center gap-6 bg-background px-6 py-10">
      {/* 装饰性网格背景 */}
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 opacity-[0.05]"
        style={{
          backgroundImage:
            'linear-gradient(#38bdf8 1px, transparent 1px), linear-gradient(90deg, #38bdf8 1px, transparent 1px)',
          backgroundSize: '48px 48px',
        }}
      />

      {/* 上次分析提示：仅空态出现。远端/句柄来源可完整还原，本地普通文件只恢复结论 */}
      <ResumeBanner />

      <div className="relative w-full max-w-xl">
        <div
          role="button"
          tabIndex={0}
          onClick={() => !busy && inputRef.current?.click()}
          onKeyDown={(e) => e.key === 'Enter' && !busy && inputRef.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); handleFiles(e.dataTransfer.files); }}
          className={[
            'group relative flex cursor-pointer flex-col items-center gap-4 rounded-lg border-2 border-dashed px-8 py-14 text-center transition-colors duration-200',
            dragOver
              ? 'border-primary bg-primary/10'
              : 'border-border bg-card/70 hover:border-primary/60 hover:bg-card',
            busy ? 'pointer-events-none' : '',
          ].join(' ')}
        >
          <input
            ref={inputRef}
            type="file"
            accept={ACCEPT_EXT.join(',')}
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />
          {/* 文件夹入口的降级通道：仅在浏览器没有 showDirectoryPicker 时启用。
              webkitdirectory 属性必须挂载后手动设置，React 对空字符串属性展开不可靠，
              未生效时 input 会退化成普通多选文件框（用户只能在文件夹里挑文件）。 */}
          <input
            ref={(el) => {
              dirRef.current = el;
              if (el) {
                el.setAttribute('webkitdirectory', '');
                el.setAttribute('directory', '');
                el.multiple = true;
                if (import.meta.env.DEV) console.log('[DropZone] 文件夹选择 input 已挂载，webkitdirectory=', el.hasAttribute('webkitdirectory'), 'multiple=', el.multiple);
              }
            }}
            type="file"
            className="hidden"
            onChange={(e) => {
              // 同一个目录再选一次也必须触发 change：不清空 value 浏览器不会再派发事件
              const picked = e.target.files ? Array.from(e.target.files) : [];
              e.target.value = '';
              handleFolder(picked);
            }}
          />
          <div className="grid size-14 place-items-center rounded-md bg-primary/15 ring-1 ring-primary/40 transition-transform duration-200 group-hover:-translate-y-0.5">
            {busy ? (
              <FileSearch size={24} className="animate-pulse text-primary" />
            ) : (
              <UploadCloud size={24} className="text-primary" />
            )}
          </div>
          <div>
            <p className="text-[15px] font-semibold text-foreground">
              {folder ? '正在拼接文件夹内的抓包…' : scanning ? '正在流式扫描大文件…' : state.parsing ? '正在解析抓包文件…' : '拖入或点击选择 pcap / pcapng 文件'}
            </p>
            <p className="mt-1 text-[12px] text-muted-foreground">
              支持经典 pcap、pcapng 与 Radiotap 链路层 · 全部在浏览器本地解析，原始数据不出本机
            </p>
          </div>
          {/* 文件夹拼接进度条 */}
          {folder && (
            <div className="w-full max-w-sm">
              <div className="mb-1 flex items-center justify-between text-[11px] text-muted-foreground">
                <span className="truncate pr-2">{folder.name || '读取目录…'}</span>
                <span className="font-hex shrink-0">
                  {folder.totalBytes ? `${fmtBytes(folder.bytesRead ?? 0)} / ${fmtBytes(folder.totalBytes)} · ` : ''}
                  {folder.done} / {folder.total} 个文件 · {folder.frames.toLocaleString()} 帧
                </span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-secondary">
                <div className="h-full rounded-full bg-primary transition-[width] duration-200" style={{ width: `${folderPct}%` }} />
              </div>
              <div className="mt-2 flex justify-center">
                <button
                  type="button"
                  onClick={(e) => { e.stopPropagation(); cancelScan(); }}
                  className="inline-flex items-center gap-1 rounded border border-border/60 px-3 py-1 text-[11.5px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
                >
                  <XCircle size={12} /> 取消拼接
                </button>
              </div>
            </div>
          )}
          {/* 流式扫描进度条 */}
          {scanning && scan && (
            <div className="w-full max-w-sm">
              <div className="mb-1 flex items-center justify-between text-[11px] text-muted-foreground">
                <span className="truncate pr-2">{scan.name}</span>
                <span className="font-hex shrink-0">{fmtBytes(scan.bytesRead)} / {fmtBytes(scan.totalBytes)} · {scan.frames.toLocaleString()} 帧</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-secondary">
                <div className="h-full rounded-full bg-primary transition-[width] duration-200" style={{ width: `${pct}%` }} />
              </div>
              <div className="mt-2 flex justify-center">
                <button
                  type="button"
                  onClick={(e) => { e.stopPropagation(); cancelScan(); }}
                  className="inline-flex items-center gap-1 rounded border border-border/60 px-3 py-1 text-[11.5px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
                >
                  <XCircle size={12} /> 取消扫描
                </button>
              </div>
            </div>
          )}
          {state.parsing && !scanning && (
            <div className="scanline relative h-1 w-64 overflow-hidden rounded-full bg-secondary" />
          )}
        </div>

        {/* 错误提示 */}
        {state.parseError && (
          <div className="mt-4 flex items-start gap-2.5 rounded border border-red-500/40 bg-red-500/10 px-4 py-3 text-[12.5px] text-red-300">
            <AlertTriangle size={15} className="mt-0.5 shrink-0 text-red-400" />
            <div>
              <p className="font-semibold">解析失败</p>
              <p className="mt-0.5 text-red-300/80">{state.parseError}</p>
            </div>
          </div>
        )}

        {/* 演示数据入口（大文件由载入逻辑自动走流式索引，无需用户区分入口） */}
        <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handlePickFolder()}
            title="弹出系统目录选择框，选中目录后自动拼接其中全部抓包（支持子目录）"
            className="inline-flex items-center gap-2 rounded border border-sky-500/50 bg-sky-500/10 px-4 py-2 text-[12.5px] font-medium text-sky-300 transition-colors duration-200 hover:bg-sky-500/20 disabled:opacity-50"
          >
            <FolderOpen size={14} />
            {picking ? '等待选择目录…' : '选择文件夹（多 pcap 按时间线拼接）'}
          </button>
          <button
            type="button"
            disabled={state.parsing || scanning}
            onClick={() => handleLoadGiant(30)}
            className="inline-flex items-center gap-2 rounded border border-violet-500/50 bg-violet-500/10 px-4 py-2 text-[12.5px] font-medium text-violet-300 transition-colors duration-200 hover:bg-violet-500/20 disabled:opacity-50"
          >
            <DatabaseZap size={14} />
            载入虚拟 30GB 测试样本
          </button>
          <button
            type="button"
            disabled={state.parsing}
            onClick={() => loadDemo(dispatch)}
            className="inline-flex items-center gap-2 rounded border border-border bg-secondary px-4 py-2 text-[12.5px] font-medium text-secondary-foreground transition-colors duration-200 hover:border-primary/50 hover:bg-accent disabled:opacity-50"
          >
            <HardDriveDownload size={14} className="text-primary" />
            载入演示抓包（办公室 5G 环境）
          </button>
          <button
            type="button"
            onClick={() => setShowRemote((v) => !v)}
            className={`inline-flex items-center gap-2 rounded border px-4 py-2 text-[12.5px] font-medium transition-colors duration-200 ${
              showRemote ? 'border-primary/60 bg-primary/15 text-primary' : 'border-border bg-card text-muted-foreground hover:border-primary/50 hover:text-foreground'
            }`}
          >
            <Server size={14} className="text-primary" />
            远端抓包源（HTTP 直链）
          </button>
          <button
            type="button"
            onClick={() => setShowLib((v) => !v)}
            className={`inline-flex items-center gap-2 rounded border px-4 py-2 text-[12.5px] font-medium transition-colors duration-200 disabled:opacity-50 ${
              showLib ? 'border-primary/60 bg-primary/15 text-primary' : 'border-border bg-card text-muted-foreground hover:border-primary/50 hover:text-foreground'
            }`}
          >
            <BookOpenCheck size={14} className="text-primary" />
            测试数据库（典型异常场景）
          </button>
          <button
            type="button"
            onClick={downloadDemoPcap}
            className="inline-flex items-center gap-2 rounded border border-border/70 bg-card px-4 py-2 text-[12.5px] font-medium text-muted-foreground transition-colors duration-200 hover:border-primary/50 hover:text-foreground"
          >
            <Download size={14} className="text-primary" />
            下载典型测试 pcap
          </button>
          <span className="text-[11px] text-muted-foreground">暂无文件？先看示例效果</span>
        </div>
        {/* 回退通道说明：系统目录选择器被拦截/浏览器不支持时，解释为什么改成了上传框 */}
        {folderHint && (
          <p className="mt-3 flex max-w-xl items-start gap-1.5 text-[11.5px] leading-relaxed text-amber-300/90">
            <Info size={13} className="mt-0.5 shrink-0" />
            <span>{folderHint}</span>
          </p>
        )}
        <p className="mt-2 text-center text-[11px] leading-relaxed text-muted-foreground/80">
          大抓包文件将自动采用流式索引：分块扫描建立帧索引，原始数据不占内存，查看/导出时按需读取
        </p>

        {/* demo 场景库面板 */}
        {showLib && (
          <div className="mt-5 w-full">
            <DemoLibraryPanel
              onPick={(id) => loadDemoScenario(id, dispatch)}
              onDownload={downloadDemoScenarioPcap}
            />
          </div>
        )}

        {/* 远端抓包源面板：HTTP 直链拉取，走与本地大文件相同的流式索引链路 */}
        {showRemote && (
          <div className="mt-5 w-full">
            <RemoteSourcePanel />
          </div>
        )}
      </div>

      {/* 底部能力说明 */}
      <div className="relative grid w-full max-w-xl grid-cols-1 gap-2 text-[11.5px] text-muted-foreground sm:grid-cols-3">
        {[
          ['STA↔AP 流拆解', '按 MAC 对聚合上下行帧与字节'],
          ['异常点映射', '重传/零窗口/Deauth 定位到帧'],
          ['数十 GB 流式载入', '分块索引 + 按需读盘，导出不占内存'],
        ].map(([t, d]) => (
          <div key={t} className="rounded border border-border/50 bg-card/50 px-3 py-2">
            <p className="font-semibold text-foreground/90">{t}</p>
            <p className="mt-0.5 leading-snug">{d}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
