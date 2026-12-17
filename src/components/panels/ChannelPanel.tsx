import { useState } from "react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { PRESSURE_CLASS, PRESSURE_LABEL, type ChannelBssStat } from "@/lib/types";
import { formatPercent } from "@/lib/format";
import { Activity, Radio, Users } from "lucide-react";

function Sparkline({ values }: { values: number[] }) {
  const data = values.length ? values : [0];
  const width = 100;
  const height = 22;
  const step = data.length > 1 ? width / (data.length - 1) : width;
  const points = data
    .map((v, i) => `${(i * step).toFixed(2)},${(height - Math.min(1, v) * height).toFixed(2)}`)
    .join(" ");
  return (
    <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" className="h-6 w-full">
      <polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
    </svg>
  );
}

function ChannelCard({ stat }: { stat: ChannelBssStat }) {
  const [open, setOpen] = useState(false);
  const peak = stat.timeline.length ? Math.max(...stat.timeline) * 100 : 0;
  const tone =
    stat.pressure === "congested"
      ? "text-rose-300"
      : stat.pressure === "busy"
        ? "text-amber-300"
        : stat.pressure === "good"
          ? "text-emerald-300"
          : "text-slate-300";

  return (
    <div className="group w-full rounded-lg border border-hairline bg-desk-850 transition-all duration-200 hover:border-signal-400/40 hover:bg-desk-800">
      <button type="button" onClick={() => setOpen((v) => !v)} className="w-full p-2.5 text-left">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <p className="truncate text-[12px] font-medium text-desk-100">{stat.ssid ?? "隐藏 SSID"}</p>
            <p className="truncate font-mono text-[10px] text-desk-300">{stat.bssid}</p>
          </div>
          <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] ${PRESSURE_CLASS[stat.pressure]}`}>
            {PRESSURE_LABEL[stat.pressure]}
          </span>
        </div>

        <div className={`mt-2 ${tone}`}>
          <Sparkline values={stat.timeline} />
        </div>

        <div className="mt-1.5 grid grid-cols-3 gap-1 font-mono text-[10px] text-desk-300">
          <span className="flex items-center gap-1">
            <Activity size={9} /> {formatPercent(stat.airtimeRatio, 0)}
          </span>
          <span className="flex items-center gap-1">
            <Radio size={9} /> CH {stat.channel || "—"}
          </span>
          <span className="flex items-center gap-1">
            <Users size={9} /> {stat.staCount}
          </span>
        </div>
      </button>

      {open && (
        <div className="border-t border-hairline px-2.5 py-2">
          <div className="grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-[10px] text-desk-300">
            <span>重传 {formatPercent(stat.retryRatio, 1)}</span>
            <span>管理帧 {formatPercent(stat.mgmtRatio, 1)}</span>
            <span>Jain {stat.jainIndex.toFixed(3)}</span>
            <span>吞吐 {stat.throughputMbps.toFixed(2)} Mbps</span>
            <span>同频 BSS {stat.coChannel}</span>
            <span>峰值 {peak.toFixed(0)}%</span>
          </div>
          <p className="mt-1.5 rounded bg-desk-900 px-2 py-1 text-[10px] leading-4 text-desk-300">{stat.suggestions[0]}</p>
          <button
            type="button"
            onClick={() => workbenchActions.openChannel(stat.bssid)}
            className="mt-1.5 w-full rounded border border-hairline bg-desk-800 px-2 py-1 text-[10px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300"
          >
            打开信道详情
          </button>
        </div>
      )}
    </div>
  );
}

export function ChannelPanel() {
  const { channels, parse } = useWorkbench();

  if (!parse) {
    return (
      <div className="px-3 py-6 text-center text-[11px] leading-5 text-desk-300">
        导入抓包后，这里会按 BSS 展示空口占用与信道压力。
      </div>
    );
  }

  if (!channels.length) {
    return (
      <div className="px-3 py-6 text-center text-[11px] leading-5 text-desk-300">
        当前抓包中未识别到 AP（Beacon / 数据帧缺少 BSSID 信息）。
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-2 p-2">
      <div className="flex items-center justify-between px-1 pb-1">
        <span className="text-[10px] uppercase tracking-[0.14em] text-desk-300">共 {channels.length} 个 BSS</span>
        <span className="font-mono text-[10px] text-desk-300">按空口占用排序</span>
      </div>
      {channels.map((stat) => (
        <ChannelCard key={stat.bssid} stat={stat} />
      ))}
    </div>
  );
}
