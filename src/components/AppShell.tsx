/**
 * 桌面外壳：标题栏 / 活动栏 / 侧边栏 / 编辑区 / 底部面板 / 状态栏
 * 参考 VSCode 的分区结构，全局拖放导入在此统一接管。
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { ActivityBar } from "@/components/layout/ActivityBar";
import { Sidebar } from "@/components/layout/Sidebar";
import { EditorArea } from "@/components/layout/EditorArea";
import { BottomPanel } from "@/components/layout/BottomPanel";
import { StatusBar } from "@/components/layout/StatusBar";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { formatBytes, formatNumber } from "@/lib/format";
import { FolderOpen, GitBranch, Loader2, PanelLeft, Radio, Upload, X } from "lucide-react";

function TopBar() {
  const { parse, sidebarOpen, loading } = useWorkbench();
  const inputRef = useRef<HTMLInputElement>(null);
  const [hovering, setHovering] = useState(false);

  const pickFile = useCallback(() => inputRef.current?.click(), []);

  const onFile = useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) void workbenchActions.loadFile(file);
    event.target.value = "";
  }, []);

  return (
    <header className="flex h-11 shrink-0 items-center gap-3 border-b border-hairline bg-desk-850 px-3">
      <div className="flex items-center gap-2">
        <div className="flex h-6 w-6 items-center justify-center rounded-md bg-signal-500/15 ring-1 ring-signal-400/30">
          <Radio size={13} className="text-signal-300" />
        </div>
        <span className="text-[13px] font-semibold tracking-tight text-desk-100">PacketScope</span>
        <span className="rounded border border-hairline bg-desk-800 px-1.5 py-0.5 font-mono text-[10px] text-desk-300">
          desktop
        </span>
      </div>

      <div className="mx-1 h-4 w-px bg-hairline" />

      <button
        type="button"
        onClick={workbenchActions.toggleSidebar}
        className="flex h-6 w-6 items-center justify-center rounded text-desk-300 transition-colors duration-200 hover:bg-desk-700 hover:text-desk-100"
        title={sidebarOpen ? "收起侧边栏" : "展开侧边栏"}
        aria-label="切换侧边栏"
      >
        <PanelLeft size={14} />
      </button>

      <div className="flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-desk-300">
        <FolderOpen size={12} className="text-desk-500" />
        <span className="truncate text-desk-200">{parse ? parse.fileName : "未打开抓包"}</span>
        {parse && (
          <span className="shrink-0 text-desk-400">
            · {formatNumber(parse.frames.length)} 帧 · {formatBytes(parse.fileSize)} · {parse.linkTypeName}
          </span>
        )}
      </div>

      <div className="ml-auto flex items-center gap-2">
        <span className="hidden items-center gap-1 rounded border border-hairline px-1.5 py-0.5 font-mono text-[10px] text-desk-300 lg:flex">
          <GitBranch size={10} /> feat/desktop-refactor
        </span>
        <button
          type="button"
          onClick={() => void workbenchActions.loadDemo()}
          disabled={loading}
          className="rounded-md border border-hairline bg-desk-800 px-2.5 py-1 text-[11px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300 disabled:opacity-50"
        >
          载入演示抓包
        </button>
        <button
          type="button"
          onClick={pickFile}
          onMouseEnter={() => setHovering(true)}
          onMouseLeave={() => setHovering(false)}
          disabled={loading}
          className="flex items-center gap-1.5 rounded-md bg-signal-500 px-2.5 py-1 text-[11px] font-medium text-desk-950 transition-all duration-200 hover:bg-signal-400 disabled:opacity-60"
        >
          {loading ? <Loader2 size={12} className="animate-spin" /> : <Upload size={12} className={hovering ? "-translate-y-px" : ""} />}
          导入 .pcap
        </button>
        <input ref={inputRef} type="file" accept=".pcap,.pcapng,.cap" onChange={onFile} className="hidden" />
      </div>
    </header>
  );
}

function ErrorRail() {
  const { error } = useWorkbench();
  if (!error) return null;
  return (
    <div className="absolute bottom-6 left-1/2 z-40 flex max-w-xl -translate-x-1/2 items-start gap-2 rounded-lg border border-rose-400/30 bg-[#20141a]/95 px-3 py-2 text-[12px] text-rose-200 shadow-[0_16px_40px_-12px_rgba(244,63,94,0.45)] backdrop-blur">
      <span className="mt-0.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
      <p className="leading-5">{error}</p>
    </div>
  );
}

export function AppShell() {
  const { loading, parse } = useWorkbench();
  const [dragging, setDragging] = useState(false);
  const demoRequested = useRef(false);

  // 支持 ?demo=1 深链直接进入演示数据，便于分享与验收
  useEffect(() => {
    if (demoRequested.current) return;
    if (!parse && new URLSearchParams(window.location.search).get("demo") === "1") {
      demoRequested.current = true;
      void workbenchActions.loadDemo();
    }
  }, [parse]);

  const onDragOver = useCallback((event: React.DragEvent) => {
    event.preventDefault();
    setDragging(true);
  }, []);

  const onDragLeave = useCallback((event: React.DragEvent) => {
    if (event.currentTarget === event.target) setDragging(false);
  }, []);

  const onDrop = useCallback((event: React.DragEvent) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) void workbenchActions.loadFile(file);
  }, []);

  return (
    <div
      className="relative flex h-screen w-full flex-col overflow-hidden bg-desk-900 text-desk-200"
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <TopBar />
      <div className="flex min-h-0 flex-1">
        <ActivityBar />
        <Sidebar />
        <main className="flex min-w-0 flex-1 flex-col">
          <EditorArea />
          <BottomPanel />
        </main>
      </div>
      <StatusBar />
      <ErrorRail />

      {dragging && (
        <div className="pointer-events-none absolute inset-0 z-50 flex items-center justify-center bg-desk-950/80 backdrop-blur-sm">
          <div className="rounded-xl border-2 border-dashed border-signal-400/60 bg-desk-850/90 px-10 py-8 text-center">
            <Upload size={26} className="mx-auto mb-3 text-signal-300" />
            <p className="text-sm font-medium text-desk-100">松开以解析抓包文件</p>
            <p className="mt-1 font-mono text-[11px] text-desk-300">.pcap / .pcapng · 全部在本地解析，数据不出本机</p>
          </div>
        </div>
      )}

      {loading && (
        <div className="absolute inset-x-0 top-0 z-40 h-[2px] overflow-hidden bg-desk-800">
          <div className="h-full w-1/3 animate-desk-sweep bg-gradient-to-r from-transparent via-signal-400 to-transparent" />
        </div>
      )}
    </div>
  );
}
