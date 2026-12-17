/**
 * 底部面板：输出日志 / 数据统计 / 异常摘要 三个页签，可折叠。
 * 依赖：@/lib/store（useWorkbench、workbenchActions）、@/lib/types、@/lib/format
 */
import { useMemo, useState } from "react";
import { ChevronDown, ChevronUp, Terminal, BarChart3, AlertTriangle, Trash2 } from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { ANOMALY_LABEL, SEVERITY_DOT, type LogLine } from "@/lib/types";
import { formatBytes, formatNumber, formatPercent, formatTs } from "@/lib/format";

type PanelTab = "output" | "stats" | "issues";

const LEVEL_CLASS: Record<LogLine["level"], string> = {
  info: "text-desk-300",
  warn: "text-amber-300",
  error: "text-rose-300",
  success: "text-signal-300",
};

const LEVEL_TAG: Record<LogLine["level"], string> = {
  info: "INFO",
  warn: "WARN",
  error: "ERR ",
  success: "OK  ",
};

function OutputTab() {
  const { logs } = useWorkbench();
  return (
    <div className="desk-scroll h-full overflow-auto px-3 py-2 font-mono text-[11px] leading-5">
      {logs.length === 0 ? (
        <p className="text-desk-500">暂无输出。导入抓包或载入演示数据后，解析过程会记录在这里。</p>
      ) : (
        logs.map((line) => (
          <div key={line.id} className="flex gap-2 whitespace-pre-wrap break-all">
            <span className="shrink-0 text-desk-500">{formatTs(line.ts / 1000)}</span>
            <span className={`shrink-0 ${LEVEL_CLASS[line.level]}`}>[{LEVEL_TAG[line.level]}]</span>
            <span className={LEVEL_CLASS[line.level]}>{line.text}</span>
          </div>
        ))
      )}
    </div>
  );
}

function StatsTab() {
  const { parse, streams, anomalies, channels, decrypt } = useWorkbench();

  const stats = useMemo(() => {
    if (!parse) return null;
    const frames = parse.frames;
    const mgmt = frames.filter((f) => f.frameType === "mgmt").length;
    const ctrl = frames.filter((f) => f.frameType === "ctrl").length;
    const data = frames.filter((f) => f.frameType === "data").length;
    const retries = frames.filter((f) => f.retry).length;
    const bytes = frames.reduce((sum, f) => sum + f.wireLen, 0);
    const rssiValues = frames.map((f) => f.rssi).filter((v): v is number => v !== null);
    const avgRssi = rssiValues.length ? Math.round(rssiValues.reduce((a, b) => a + b, 0) / rssiValues.length) : null;
    return { total: frames.length, mgmt, ctrl, data, retries, bytes, avgRssi };
  }, [parse]);

  if (!parse || !stats) {
    return <p className="px-3 py-3 text-[11px] text-desk-500">尚未载入抓包，暂无统计数据。</p>;
  }

  const cells: Array<{ label: string; value: string; tone?: string }> = [
    { label: "总帧数", value: formatNumber(stats.total) },
    { label: "管理帧", value: formatNumber(stats.mgmt) },
    { label: "控制帧", value: formatNumber(stats.ctrl) },
    { label: "数据帧", value: formatNumber(stats.data) },
    { label: "重传帧", value: formatNumber(stats.retries), tone: stats.retries > 0 ? "text-amber-300" : undefined },
    { label: "总字节", value: formatBytes(stats.bytes) },
    { label: "平均 RSSI", value: stats.avgRssi !== null ? `${stats.avgRssi} dBm` : "—" },
    { label: "抓包时长", value: `${parse.durationSec.toFixed(2)} s` },
    { label: "STA-AP 流", value: formatNumber(streams.length) },
    { label: "异常点", value: formatNumber(anomalies.length), tone: anomalies.length ? "text-rose-300" : undefined },
    { label: "BSS 数量", value: formatNumber(channels.length) },
    { label: "加密帧", value: formatNumber(decrypt.encryptedFrames) },
    { label: "已解密", value: formatNumber(decrypt.decryptedFrames), tone: decrypt.decryptedFrames ? "text-signal-300" : undefined },
    { label: "解析耗时", value: `${parse.parseMs} ms` },
  ];

  return (
    <div className="desk-scroll h-full overflow-auto px-3 py-2">
      <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 sm:grid-cols-3 lg:grid-cols-5">
        {cells.map((cell) => (
          <div key={cell.label} className="flex items-baseline justify-between gap-2 border-b border-hairline/60 pb-1">
            <span className="text-[11px] text-desk-300">{cell.label}</span>
            <span className={`font-mono text-[11px] tabular-nums ${cell.tone ?? "text-desk-100"}`}>{cell.value}</span>
          </div>
        ))}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-desk-500">
        <span>格式 {parse.format.toUpperCase()}</span>
        <span>链路层 {parse.linkTypeName}</span>
        <span>文件 {formatBytes(parse.fileSize)}</span>
        <span>重传占比 {formatPercent(stats.total ? stats.retries / stats.total : 0)}</span>
      </div>
    </div>
  );
}

function IssuesTab() {
  const { anomalies, selectedAnomalyId } = useWorkbench();
  const top = anomalies.slice(0, 40);

  if (top.length === 0) {
    return <p className="px-3 py-3 text-[11px] text-desk-500">当前抓包未发现异常点。</p>;
  }

  return (
    <div className="desk-scroll h-full overflow-auto">
      <table className="w-full border-collapse text-[11px]">
        <thead className="sticky top-0 bg-desk-850 text-desk-300">
          <tr className="text-left">
            <th className="px-3 py-1 font-medium">严重度</th>
            <th className="px-2 py-1 font-medium">类型</th>
            <th className="px-2 py-1 font-medium">帧</th>
            <th className="px-2 py-1 font-medium">证据</th>
            <th className="px-2 py-1 font-medium">指标</th>
          </tr>
        </thead>
        <tbody>
          {top.map((anomaly) => (
            <tr
              key={anomaly.id}
              onClick={() => workbenchActions.openAnomaly(anomaly.id)}
              className={`row-hover cursor-pointer border-t border-hairline/60 ${
                selectedAnomalyId === anomaly.id ? "bg-signal-500/10" : ""
              }`}
            >
              <td className="px-3 py-1">
                <span className="flex items-center gap-1.5 text-desk-200">
                  <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[anomaly.severity]}`} />
                  {anomaly.severity === "critical" ? "严重" : anomaly.severity === "warning" ? "警告" : "提示"}
                </span>
              </td>
              <td className="px-2 py-1 text-desk-100">{ANOMALY_LABEL[anomaly.kind]}</td>
              <td className="px-2 py-1 font-mono text-desk-300">#{anomaly.frameIndex}</td>
              <td className="max-w-[420px] truncate px-2 py-1 font-mono text-desk-300" title={anomaly.evidence}>
                {anomaly.evidence}
              </td>
              <td className="px-2 py-1 font-mono text-desk-200">{anomaly.metric ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function BottomPanel() {
  const { logs, anomalies } = useWorkbench();
  const [open, setOpen] = useState(true);
  const [tab, setTab] = useState<PanelTab>("output");

  const tabs: Array<{ id: PanelTab; label: string; icon: typeof Terminal; badge?: number }> = [
    { id: "output", label: "输出", icon: Terminal, badge: logs.length || undefined },
    { id: "stats", label: "数据统计", icon: BarChart3 },
    { id: "issues", label: "异常摘要", icon: AlertTriangle, badge: anomalies.length || undefined },
  ];

  return (
    <section className="shrink-0 border-t border-hairline bg-desk-850">
      <div className="flex h-8 items-center gap-1 px-2">
        {tabs.map((item) => {
          const active = tab === item.id && open;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setTab(item.id);
                setOpen(true);
              }}
              className={`flex items-center gap-1.5 rounded px-2 py-1 text-[11px] transition-colors duration-200 ${
                active ? "bg-desk-700 text-desk-100" : "text-desk-300 hover:bg-desk-800 hover:text-desk-100"
              }`}
            >
              <item.icon size={11} />
              {item.label}
              {item.badge ? (
                <span className="rounded bg-desk-600 px-1 font-mono text-[9px] text-desk-200">{item.badge}</span>
              ) : null}
            </button>
          );
        })}

        <div className="ml-auto flex items-center gap-1">
          <button
            type="button"
            onClick={() => workbenchActions.pushLog("info", "输出面板已刷新")}
            className="flex h-6 w-6 items-center justify-center rounded text-desk-300 transition-colors duration-200 hover:bg-desk-700 hover:text-desk-100"
            title="刷新输出"
            aria-label="刷新输出"
          >
            <Trash2 size={12} />
          </button>
          <button
            type="button"
            onClick={() => setOpen((prev) => !prev)}
            className="flex h-6 w-6 items-center justify-center rounded text-desk-300 transition-colors duration-200 hover:bg-desk-700 hover:text-desk-100"
            title={open ? "折叠面板" : "展开面板"}
            aria-label="折叠面板"
          >
            {open ? <ChevronDown size={13} /> : <ChevronUp size={13} />}
          </button>
        </div>
      </div>

      {open && (
        <div className="h-[168px] border-t border-hairline bg-desk-900">
          {tab === "output" && <OutputTab />}
          {tab === "stats" && <StatsTab />}
          {tab === "issues" && <IssuesTab />}
        </div>
      )}
    </section>
  );
}
