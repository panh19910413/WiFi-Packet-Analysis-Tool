import { useCallback, useRef, useState } from "react";
import {
  FileArchive,
  FileWarning,
  FolderOpen,
  HardDrive,
  Layers,
  Loader2,
  Radio,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { formatBytes, formatNumber } from "@/lib/format";

function InfoRow({ label, value, mono = true }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-1.5">
      <span className="shrink-0 text-[11px] text-desk-300">{label}</span>
      <span className={`truncate text-right text-[11px] text-desk-100 ${mono ? "font-mono" : ""}`} title={value}>
        {value}
      </span>
    </div>
  );
}

export function ExplorerPanel() {
  const { parse, loading, anomalies, streams, decrypt } = useWorkbench();
  const inputRef = useRef<HTMLInputElement>(null);
  const [hover, setHover] = useState(false);

  const onFile = useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) void workbenchActions.loadFile(file);
    event.target.value = "";
  }, []);

  const critical = anomalies.filter((a) => a.severity === "critical").length;

  return (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between px-3 py-2">
        <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-desk-300">抓包文件</span>
        {parse && (
          <button
            type="button"
            onClick={workbenchActions.clear}
            className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-desk-300 transition-colors duration-200 hover:bg-desk-700 hover:text-rose-300"
            title="关闭当前抓包"
          >
            <Trash2 size={10} /> 关闭
          </button>
        )}
      </div>

      <div className="px-3">
        <button
          type="button"
          onClick={() => inputRef.current?.click()}
          onMouseEnter={() => setHover(true)}
          onMouseLeave={() => setHover(false)}
          disabled={loading}
          className="group flex w-full flex-col items-center gap-1.5 rounded-lg border border-dashed border-desk-500 bg-desk-850/60 px-3 py-4 transition-all duration-200 hover:border-signal-400/60 hover:bg-signal-500/[0.06] disabled:opacity-60"
        >
          {loading ? (
            <Loader2 size={18} className="animate-spin text-signal-300" />
          ) : (
            <Upload size={18} className={`text-desk-300 transition-transform duration-200 ${hover ? "-translate-y-0.5 text-signal-300" : ""}`} />
          )}
          <span className="text-[11px] font-medium text-desk-100">
            {loading ? "正在解析抓包文件…" : "拖入或点击选择 pcap / pcapng 文件"}
          </span>
          <span className="font-mono text-[10px] text-desk-300">.pcap / .pcapng</span>
        </button>
        <input ref={inputRef} type="file" accept=".pcap,.pcapng,.cap" onChange={onFile} className="hidden" />
        {loading && <div className="relative mt-2 h-0.5 w-full overflow-hidden rounded-full bg-desk-700"><div className="h-full w-1/3 animate-desk-sweep bg-signal-400" /></div>}
        <div className="mt-2 grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={() => void workbenchActions.loadDemo()}
            disabled={loading}
            className="rounded-md border border-hairline bg-desk-800 px-2 py-1.5 text-[11px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300 disabled:opacity-50"
          >
            载入演示抓包（办公室 5G 环境）
          </button>
          <button
            type="button"
            onClick={() => void workbenchActions.downloadDemoPcap()}
            className="rounded-md border border-hairline bg-desk-800 px-2 py-1.5 text-[11px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300"
          >
            下载典型测试 pcap
          </button>
        </div>
      </div>

      <div className="desk-scroll mt-3 min-h-0 flex-1 overflow-y-auto px-3 pb-4">
        {!parse ? (
          <div className="mt-6 rounded-lg border border-hairline bg-desk-850/50 p-3">
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-desk-200">
              <FolderOpen size={12} className="text-desk-300" /> 暂无文件？先看示例效果
            </div>
            <p className="mt-1.5 text-[11px] leading-5 text-desk-300">
              支持经典 pcap、pcapng 与 Radiotap 链路层 · 全部在浏览器本地解析，原始数据不出本机。
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="rounded-lg border border-hairline bg-desk-850/60 p-2.5">
              <div className="flex items-center gap-1.5">
                <FileArchive size={12} className="shrink-0 text-signal-300" />
                <span className="truncate font-mono text-[11px] text-desk-100" title={parse.fileName}>
                  {parse.fileName}
                </span>
              </div>
              <div className="mt-1.5 divide-y divide-hairline">
                <InfoRow label="格式" value={parse.format.toUpperCase()} />
                <InfoRow label="链路层" value={parse.linkTypeName} />
                <InfoRow label="文件大小" value={formatBytes(parse.fileSize)} />
                <InfoRow label="帧数" value={formatNumber(parse.frames.length)} />
                <InfoRow label="时长" value={`${parse.durationSec.toFixed(3)} s`} />
                <InfoRow label="解析耗时" value={`${parse.parseMs} ms`} />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-lg border border-hairline bg-desk-850/60 p-2">
                <div className="flex items-center gap-1 text-[10px] text-desk-300">
                  <Layers size={10} /> STA-AP 流
                </div>
                <p className="mt-1 font-mono text-[15px] text-desk-100">{streams.length}</p>
              </div>
              <div className="rounded-lg border border-hairline bg-desk-850/60 p-2">
                <div className="flex items-center gap-1 text-[10px] text-desk-300">
                  <FileWarning size={10} /> 异常点
                </div>
                <p className="mt-1 font-mono text-[15px] text-desk-100">
                  {anomalies.length}
                  {critical > 0 && <span className="ml-1 text-[10px] text-rose-300">严重 {critical}</span>}
                </p>
              </div>
              <div className="rounded-lg border border-hairline bg-desk-850/60 p-2">
                <div className="flex items-center gap-1 text-[10px] text-desk-300">
                  <ShieldCheck size={10} /> 加密帧
                </div>
                <p className="mt-1 font-mono text-[15px] text-desk-100">{decrypt.encryptedFrames}</p>
              </div>
              <div className="rounded-lg border border-hairline bg-desk-850/60 p-2">
                <div className="flex items-center gap-1 text-[10px] text-desk-300">
                  <Radio size={10} /> 已解密
                </div>
                <p className="mt-1 font-mono text-[15px] text-signal-300">{decrypt.decryptedFrames}</p>
              </div>
            </div>

            {parse.warnings.length > 0 && (
              <div className="rounded-lg border border-amber-400/25 bg-amber-500/[0.07] p-2.5">
                <div className="flex items-center gap-1 text-[10px] font-medium text-amber-300">
                  <FileWarning size={10} /> 解析提示
                </div>
                <ul className="mt-1 space-y-1">
                  {parse.warnings.slice(0, 4).map((warning) => (
                    <li key={warning} className="text-[10px] leading-4 text-amber-200/80">
                      · {warning}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex items-center gap-1.5 rounded-lg border border-hairline bg-desk-850/40 px-2.5 py-2 text-[10px] text-desk-300">
              <HardDrive size={10} className="shrink-0" />
              本地解析 · 数据不出本机
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
