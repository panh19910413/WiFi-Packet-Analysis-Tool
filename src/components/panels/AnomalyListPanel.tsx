import { useMemo, useState } from "react";
import { AlertTriangle, Archive, Download, Filter, Loader2, ShieldAlert, Info } from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { ANOMALY_LABEL, SEVERITY_CLASS, SEVERITY_DOT, SEVERITY_LABEL, type AnomalySeverity } from "@/lib/types";
import { formatTs } from "@/lib/format";

const FILTERS: Array<{ key: "all" | AnomalySeverity; label: string }> = [
  { key: "all", label: "全部" },
  { key: "critical", label: "严重" },
  { key: "warning", label: "警告" },
  { key: "info", label: "提示" },
];

export function AnomalyListPanel() {
  const { anomalies, streams, selectedAnomalyId, selectedStreamId, parse, exporting, contextRadius } = useWorkbench();
  const [filter, setFilter] = useState<"all" | AnomalySeverity>("all");
  const [onlyStream, setOnlyStream] = useState(false);

  const counts = useMemo(() => {
    const base = { critical: 0, warning: 0, info: 0 };
    for (const item of anomalies) base[item.severity] += 1;
    return base;
  }, [anomalies]);

  const rows = useMemo(() => {
    return anomalies.filter((item) => {
      if (filter !== "all" && item.severity !== filter) return false;
      if (onlyStream && selectedStreamId && item.streamId !== selectedStreamId) return false;
      return true;
    });
  }, [anomalies, filter, onlyStream, selectedStreamId]);

  const streamLabel = (streamId: string) => {
    const stream = streams.find((s) => s.id === streamId);
    if (!stream) return "全局";
    return `${stream.sta.slice(-8)} → ${stream.ap.slice(-8)}`;
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center gap-1.5 border-b border-hairline px-2 py-1.5">
        <Filter size={11} className="text-desk-500" />
        {FILTERS.map((item) => {
          const active = filter === item.key;
          const count = item.key === "all" ? anomalies.length : counts[item.key];
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => setFilter(item.key)}
              className={`rounded px-1.5 py-0.5 font-mono text-[10px] transition-colors duration-200 ${
                active
                  ? "bg-signal-500/15 text-signal-300 ring-1 ring-signal-400/30"
                  : "text-desk-300 hover:bg-desk-700 hover:text-desk-100"
              }`}
            >
              {item.label}
              <span className="ml-1 text-desk-500">{count}</span>
            </button>
          );
        })}
      </div>

      <div className="flex items-center justify-between border-b border-hairline px-2 py-1">
        <label className="flex cursor-pointer items-center gap-1.5 text-[10px] text-desk-300">
          <input
            type="checkbox"
            checked={onlyStream}
            onChange={(event) => setOnlyStream(event.target.checked)}
            className="h-3 w-3 accent-teal-400"
          />
          仅当前流
        </label>
        <button
          type="button"
          onClick={() => void workbenchActions.exportAllContexts()}
          disabled={!parse || anomalies.length === 0 || exporting}
          className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-desk-300 transition-colors duration-200 hover:bg-desk-700 hover:text-signal-300 disabled:opacity-40"
          title="每个异常点导出上下文窗口小 pcap，打包 ZIP"
        >
          {exporting ? <Loader2 size={10} className="animate-spin" /> : <Download size={10} />}
          {exporting ? "打包中…" : "导出全部"}
        </button>
      </div>

      <div className="desk-scroll min-h-0 flex-1 overflow-y-auto">
        {rows.length === 0 ? (
          <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
            <ShieldAlert size={20} className="text-desk-500" />
            <p className="text-[11px] text-desk-300">当前筛选下未发现异常点</p>
            <p className="text-[10px] leading-4 text-desk-500">切换严重度或选择其他 STA-AP 流查看</p>
          </div>
        ) : (
          <ul className="divide-y divide-hairline/60">
            {rows.map((item) => {
              const active = item.id === selectedAnomalyId;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => workbenchActions.openAnomaly(item.id)}
                    className={`row-hover flex w-full flex-col gap-1 px-2 py-1.5 text-left ${
                      active ? "bg-signal-500/10" : ""
                    }`}
                  >
                    <div className="flex items-center gap-1.5">
                      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${SEVERITY_DOT[item.severity]}`} />
                      <span className="truncate text-[11px] font-medium text-desk-100">
                        {ANOMALY_LABEL[item.kind]}
                      </span>
                      <span
                        className={`ml-auto shrink-0 rounded border px-1 py-px font-mono text-[9px] ${SEVERITY_CLASS[item.severity]}`}
                      >
                        {SEVERITY_LABEL[item.severity]}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-desk-500">
                      <span>#{item.frameIndex}</span>
                      <span>{formatTs(item.ts)}</span>
                      {item.metric && <span className="truncate text-desk-300">{item.metric}</span>}
                    </div>
                    <p className="truncate text-[10px] text-desk-300">{streamLabel(item.streamId)}</p>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="border-t border-hairline px-2 py-2">
        <div className="flex items-center gap-1.5 text-[10px] font-medium text-desk-200">
          <Archive size={11} className="text-signal-400" />
          异常上下文批量备份
        </div>
        <p className="mt-1 text-[10px] leading-4 text-desk-500">
          {anomalies.length} 个异常点 · 每个生成 {contextRadius * 2 + 1} 帧窗口的小 pcap，打包 ZIP
        </p>
        <button
          type="button"
          onClick={() => void workbenchActions.exportAllContexts()}
          disabled={!parse || anomalies.length === 0 || exporting}
          className="mt-1.5 flex w-full items-center justify-center gap-1.5 rounded-md bg-signal-500 px-2 py-1 text-[11px] font-medium text-desk-950 transition-colors duration-200 hover:bg-signal-400 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {exporting ? <Loader2 size={11} className="animate-spin" /> : <Download size={11} />}
          {exporting ? "打包中…" : "导出全部 ZIP"}
        </button>
      </div>

      <div className="flex items-center gap-2 border-t border-hairline px-2 py-1 font-mono text-[10px] text-desk-500">
        <AlertTriangle size={10} className="text-amber-400/70" />
        <span>{rows.length} / {anomalies.length} 条</span>
        <span className="ml-auto flex items-center gap-1">
          <Info size={10} /> 点击定位帧
        </span>
      </div>
    </div>
  );
}
