import { useMemo, useState } from "react";
import { ArrowDownLeft, ArrowUpRight, Filter, Radio, Search, Wifi } from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { formatBytes, formatNumber, shortMac } from "@/lib/format";
import { cn } from "@/lib/utils";

type SortKey = "frames" | "bytes" | "rssi";

const SORTS: { key: SortKey; label: string }[] = [
  { key: "frames", label: "帧数" },
  { key: "bytes", label: "字节" },
  { key: "rssi", label: "信号" },
];

function rssiTone(rssi: number | null): string {
  if (rssi === null) return "text-desk-300";
  if (rssi < -75) return "text-rose-300";
  if (rssi < -65) return "text-amber-300";
  return "text-emerald-300";
}

export function StreamListPanel() {
  const { streams, selectedStreamId, parse } = useWorkbench();
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("frames");

  const rows = useMemo(() => {
    const keyword = query.trim().toLowerCase();
    const filtered = streams.filter((stream) => {
      if (!keyword) return true;
      return (
        stream.sta.toLowerCase().includes(keyword) ||
        stream.ap.toLowerCase().includes(keyword) ||
        (stream.ssid ?? "").toLowerCase().includes(keyword)
      );
    });
    return [...filtered].sort((a, b) => {
      if (sortKey === "bytes") return b.upBytes + b.downBytes - (a.upBytes + a.downBytes);
      if (sortKey === "rssi") return (b.avgRssi ?? -100) - (a.avgRssi ?? -100);
      return b.upFrames + b.downFrames - (a.upFrames + a.downFrames);
    });
  }, [streams, query, sortKey]);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between px-3 pb-2 pt-3">
        <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-desk-300">STA-AP 流</span>
        <span className="font-mono text-[10px] text-desk-500">{formatNumber(streams.length)} 条</span>
      </div>

      <div className="px-3 pb-2">
        <div className="flex items-center gap-1.5 rounded-md border border-hairline bg-desk-900 px-2 py-1.5 focus-within:border-signal-400/50">
          <Search size={12} className="shrink-0 text-desk-500" />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="过滤 MAC / SSID"
            className="w-full bg-transparent font-mono text-[11px] text-desk-100 placeholder:text-desk-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="flex items-center gap-1 px-3 pb-2">
        <Filter size={11} className="text-desk-500" />
        {SORTS.map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() => setSortKey(item.key)}
            className={cn(
              "rounded px-1.5 py-0.5 text-[10px] transition-colors duration-200",
              sortKey === item.key
                ? "bg-signal-500/15 text-signal-300"
                : "text-desk-300 hover:bg-desk-700 hover:text-desk-100",
            )}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div className="desk-scroll min-h-0 flex-1 overflow-y-auto px-2 pb-3">
        {rows.length === 0 ? (
          <div className="mx-1 mt-6 rounded-lg border border-dashed border-hairline px-3 py-6 text-center">
            <Wifi size={18} className="mx-auto mb-2 text-desk-500" />
            <p className="text-[11px] leading-5 text-desk-300">
              {parse ? "未识别到 STA-AP 数据流（文件可能不含 802.11 数据帧）" : "先导入抓包文件或载入演示数据"}
            </p>
          </div>
        ) : (
          rows.map((stream) => {
            const active = stream.id === selectedStreamId;
            const total = stream.upFrames + stream.downFrames;
            const upRatio = total > 0 ? stream.upFrames / total : 0;
            return (
              <button
                key={stream.id}
                type="button"
                onClick={() => workbenchActions.openStream(stream.id)}
                className={cn(
                  "row-hover mb-1 w-full rounded-md border px-2 py-1.5 text-left",
                  active
                    ? "border-signal-400/40 bg-signal-500/10"
                    : "border-transparent hover:border-hairline",
                )}
              >
                <div className="flex items-center gap-1.5">
                  <Radio size={11} className={active ? "text-signal-300" : "text-desk-500"} />
                  <span className="truncate font-mono text-[11px] text-desk-100">{shortMac(stream.sta)}</span>
                  <span className="ml-auto shrink-0 font-mono text-[10px] text-desk-300">{formatNumber(total)}</span>
                </div>
                <div className="mt-1 flex items-center gap-1.5 pl-[18px]">
                  <span className="truncate text-[10px] text-desk-300">{stream.ssid ?? "隐藏 SSID"}</span>
                  <span className={cn("ml-auto shrink-0 font-mono text-[10px]", rssiTone(stream.avgRssi))}>
                    {stream.avgRssi !== null ? `${stream.avgRssi}dBm` : "—"}
                  </span>
                </div>
                <div className="mt-1 flex h-1 overflow-hidden rounded-full bg-desk-700 pl-[18px]">
                  <div className="h-full bg-signal-400/70" style={{ width: `${upRatio * 100}%` }} />
                  <div className="h-full bg-sky-400/50" style={{ width: `${(1 - upRatio) * 100}%` }} />
                </div>
                <div className="mt-1 flex items-center gap-2 pl-[18px] font-mono text-[9px] text-desk-500">
                  <span className="flex items-center gap-0.5">
                    <ArrowUpRight size={9} /> {formatBytes(stream.upBytes)}
                  </span>
                  <span className="flex items-center gap-0.5">
                    <ArrowDownLeft size={9} /> {formatBytes(stream.downBytes)}
                  </span>
                  {stream.retries > 0 && <span className="text-amber-300/80">重传 {stream.retries}</span>}
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}
