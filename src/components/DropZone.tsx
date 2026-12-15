// ============ pcap 文件拖拽上传区（含解析动画/错误提示/演示数据/demo 场景库）============
import { useRef, useState } from 'react';
import { AlertTriangle, BookOpenCheck, Download, FileSearch, HardDriveDownload, UploadCloud } from 'lucide-react';
import { parseFile, loadDemo, downloadDemoPcap, loadDemoScenario, downloadDemoScenarioPcap, useAnalysis } from '@/lib/analysis-store';
import { DemoLibraryPanel } from './DemoLibraryPanel';

const ACCEPT_EXT = ['.pcap', '.pcapng', '.cap', '.dmp'];

export function DropZone() {
  const { state, dispatch } = useAnalysis();
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragOver, setDragOver] = useState(false);
  const [showLib, setShowLib] = useState(false);

  const handleFiles = (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    const ok = ACCEPT_EXT.some((e) => file.name.toLowerCase().endsWith(e)) || file.size > 0;
    if (!ok) {
      dispatch({ type: 'PARSE_ERROR', message: '请选择 .pcap / .pcapng 抓包文件' });
      return;
    }
    void parseFile(file, dispatch);
  };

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

      <div className="relative w-full max-w-xl">
        <div
          role="button"
          tabIndex={0}
          onClick={() => !state.parsing && inputRef.current?.click()}
          onKeyDown={(e) => e.key === 'Enter' && !state.parsing && inputRef.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); handleFiles(e.dataTransfer.files); }}
          className={[
            'group relative flex cursor-pointer flex-col items-center gap-4 rounded-lg border-2 border-dashed px-8 py-14 text-center transition-colors duration-200',
            dragOver
              ? 'border-primary bg-primary/10'
              : 'border-border bg-card/70 hover:border-primary/60 hover:bg-card',
            state.parsing ? 'pointer-events-none' : '',
          ].join(' ')}
        >
          <input
            ref={inputRef}
            type="file"
            accept={ACCEPT_EXT.join(',')}
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />
          <div className="grid size-14 place-items-center rounded-md bg-primary/15 ring-1 ring-primary/40 transition-transform duration-200 group-hover:-translate-y-0.5">
            {state.parsing ? (
              <FileSearch size={24} className="animate-pulse text-primary" />
            ) : (
              <UploadCloud size={24} className="text-primary" />
            )}
          </div>
          <div>
            <p className="text-[15px] font-semibold text-foreground">
              {state.parsing ? '正在解析抓包文件…' : '拖入或点击选择 pcap / pcapng 文件'}
            </p>
            <p className="mt-1 text-[12px] text-muted-foreground">
              支持经典 pcap、pcapng 与 Radiotap 链路层 · 全部在浏览器本地解析，原始数据不出本机
            </p>
          </div>
          {state.parsing && (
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

        {/* 演示数据入口 */}
        <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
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

        {/* demo 场景库面板 */}
        {showLib && (
          <div className="mt-5 w-full">
            <DemoLibraryPanel
              onPick={(id) => loadDemoScenario(id, dispatch)}
              onDownload={downloadDemoScenarioPcap}
            />
          </div>
        )}
      </div>

      {/* 底部能力说明 */}
      <div className="relative grid w-full max-w-xl grid-cols-1 gap-2 text-[11.5px] text-muted-foreground sm:grid-cols-3">
        {[
          ['STA↔AP 流拆解', '按 MAC 对聚合上下行帧与字节'],
          ['异常点映射', '重传/零窗口/Deauth 定位到帧'],
          ['上下文小 pcap', '一键导出异常前后帧窗口备份'],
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
