/**
 * 编辑区：VSCode 式多标签 + 按 tab.kind 切换视图。
 * 依赖：@/lib/store（useWorkbench / workbenchActions）、@/lib/types、@/lib/format
 */
import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  FileText,
  Layers,
  Radio,
  Unlock,
  X,
  type LucideIcon,
} from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import {
  ANOMALY_LABEL,
  PRESSURE_CLASS,
  PRESSURE_LABEL,
  SEVERITY_CLASS,
  SEVERITY_DOT,
  SEVERITY_LABEL,
  type EditorTab,
  type TabKind,
} from "@/lib/types";
import {
  asciiPreview,
  formatBytes,
  formatNumber,
  formatPercent,
  formatTs,
  hexDump,
  tcpFlagLabels,
} from "@/lib/format";
import { DecryptedFramesView } from "@/components/views/DecryptedFramesView";

const TAB_ICON: Record<TabKind, LucideIcon> = {
  welcome: Radio,
  overview: BarChart3,
  stream: Layers,
  anomaly: AlertTriangle,
  frame: FileText,
  channel: Activity,
  decrypted: Unlock,
};

function TabStrip() {
  const { tabs, activeTabId } = useWorkbench();
  return (
    <div className="flex h-9 shrink-0 items-stretch overflow-x-auto border-b border-hairline bg-desk-850 desk-scroll">
      {tabs.map((tab) => {
        const Icon = TAB_ICON[tab.kind];
        const active = tab.id === activeTabId;
        return (
          <div
            key={tab.id}
            className={`group flex min-w-0 shrink-0 items-center gap-1.5 border-r border-hairline px-3 text-[12px] transition-colors duration-200 ${
              active ? "tab-underline bg-desk-800 text-desk-100" : "text-desk-300 hover:bg-desk-800/60 hover:text-desk-200"
            }`}
          >
            <button type="button" onClick={() => workbenchActions.setActiveTab(tab.id)} className="flex min-w-0 items-center gap-1.5">
              <Icon size={12} className={active ? "text-signal-300" : "text-desk-500"} />
              <span className="max-w-[180px] truncate">{tab.title}</span>
            </button>
            {tab.kind !== "welcome" && (
              <button
                type="button"
                onClick={() => workbenchActions.closeTab(tab.id)}
                className="ml-1 rounded p-0.5 text-desk-500 opacity-0 transition-opacity duration-150 hover:bg-desk-600 hover:text-desk-100 group-hover:opacity-100"
                aria-label={`关闭 ${tab.title}`}
              >
                <X size={11} />
              </button>
            )}
          </div>
        );
      })}
    </div>
  );
}

function EmptyHint({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-2 text-center">
      <Radio size={22} className="text-desk-500" />
      <p className="text-[13px] text-desk-200">{title}</p>
      <p className="max-w-sm text-[11px] leading-5 text-desk-300">{hint}</p>
    </div>
  );
}

function WelcomeView() {
  const { parse } = useWorkbench();
  return (
    <div className="mx-auto max-w-3xl px-8 py-10">
      <p className="font-mono text-[10px] uppercase tracking-[0.28em] text-signal-400">PacketScope · Desktop</p>
      <h1 className="mt-3 text-2xl font-semibold tracking-tight text-desk-100">WiFi 通讯数据分析工作台</h1>
      <p className="mt-2 max-w-xl text-[12px] leading-6 text-desk-300">
        拖入 .pcap / .pcapng 即可在本地完成 STA-AP 流拆解、异常点定位与 WPA2 解密，原始数据不出本机。
      </p>
      <div className="mt-6 grid gap-2 sm:grid-cols-2">
        {[
          ["流拆解", "按 MAC 对聚合上下行帧与字节"],
          ["异常点映射", "重传 / 零窗口 / Deauth 定位到帧"],
          ["上下文小 pcap", "一键导出异常前后帧窗口备份"],
          ["信道资源", "Airtime 占用与 Jain 公平性"],
        ].map(([title, desc]) => (
          <div key={title} className="rounded-lg border border-hairline bg-desk-850/70 px-3 py-2.5">
            <p className="text-[12px] font-medium text-desk-100">{title}</p>
            <p className="mt-0.5 text-[11px] text-desk-300">{desc}</p>
          </div>
        ))}
      </div>
      <div className="mt-6 flex gap-2">
        <button
          type="button"
          onClick={() => void workbenchActions.loadDemo()}
          className="rounded-md bg-signal-500 px-3 py-1.5 text-[12px] font-medium text-desk-950 transition-colors duration-200 hover:bg-signal-400"
        >
          载入演示抓包
        </button>
        {parse && (
          <button
            type="button"
            onClick={workbenchActions.openOverview}
            className="rounded-md border border-hairline px-3 py-1.5 text-[12px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300"
          >
            查看分析概览
          </button>
        )}
      </div>
    </div>
  );
}

function OverviewView() {
  const { parse, streams, anomalies, channels, decrypt } = useWorkbench();
  if (!parse) return <EmptyHint title="暂无抓包" hint="拖入 .pcap / .pcapng 文件，或载入演示抓包开始分析。" />;
  const critical = anomalies.filter((a) => a.severity === "critical").length;
  const warning = anomalies.filter((a) => a.severity === "warning").length;
  const cards = [
    ["帧数", formatNumber(parse.frames.length)],
    ["STA-AP 流", formatNumber(streams.length)],
    ["异常点", `${anomalies.length}（严重 ${critical} / 警告 ${warning}）`],
    ["BSS", formatNumber(channels.length)],
    ["解密帧", `${decrypt.decryptedFrames} / ${decrypt.encryptedFrames}`],
    ["解析耗时", `${parse.parseMs} ms`],
  ];
  return (
    <div className="px-6 py-5">
      <h2 className="text-[15px] font-semibold text-desk-100">{parse.fileName}</h2>
      <p className="mt-1 font-mono text-[11px] text-desk-300">
        {parse.format.toUpperCase()} · {parse.linkTypeName} · {formatBytes(parse.fileSize)} · 时长 {parse.durationSec.toFixed(2)}s
      </p>
      <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {cards.map(([label, value]) => (
          <div key={label} className="rounded-lg border border-hairline bg-desk-850/70 px-3 py-2.5">
            <p className="text-[10px] uppercase tracking-wider text-desk-300">{label}</p>
            <p className="mt-1 font-mono text-[13px] text-desk-100">{value}</p>
          </div>
        ))}
      </div>
      <h3 className="mt-6 text-[12px] font-medium text-desk-200">异常分布</h3>
      <div className="mt-2 flex flex-wrap gap-1.5">
        {anomalies.length === 0 && <p className="text-[11px] text-desk-300">当前抓包未发现异常点。</p>}
        {Object.entries(
          anomalies.reduce<Record<string, number>>((acc, a) => {
            acc[a.kind] = (acc[a.kind] ?? 0) + 1;
            return acc;
          }, {}),
        ).map(([kind, count]) => (
          <span key={kind} className="rounded border border-hairline bg-desk-800 px-2 py-0.5 font-mono text-[10px] text-desk-200">
            {ANOMALY_LABEL[kind as keyof typeof ANOMALY_LABEL]} × {count}
          </span>
        ))}
      </div>
    </div>
  );
}

function StreamView({ refId }: { refId?: string }) {
  const { streams, anomalies } = useWorkbench();
  const stream = streams.find((s) => s.id === refId);
  if (!stream) return <EmptyHint title="未选择 STA-AP 流" hint="在左侧「流分析」面板中选择一条流查看上下行明细。" />;
  const related = anomalies.filter((a) => a.streamId === stream.id);
  const rows: Array<[string, string]> = [
    ["STA", stream.sta],
    ["AP", stream.ap],
    ["BSSID", stream.bssid],
    ["SSID", stream.ssid ?? "—"],
    ["信道", stream.channel !== null ? String(stream.channel) : "—"],
    ["上行", `${formatNumber(stream.upFrames)} 帧 / ${formatBytes(stream.upBytes)}`],
    ["下行", `${formatNumber(stream.downFrames)} 帧 / ${formatBytes(stream.downBytes)}`],
    ["重传", formatNumber(stream.retries)],
    ["平均 RSSI", stream.avgRssi !== null ? `${stream.avgRssi} dBm` : "—"],
    ["加密帧", formatNumber(stream.encryptedFrames)],
  ];
  return (
    <div className="px-6 py-5">
      <h2 className="text-[15px] font-semibold text-desk-100">STA-AP 流详情</h2>
      <dl className="mt-3 grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-baseline justify-between gap-3 border-b border-hairline/60 py-1">
            <dt className="text-[11px] text-desk-300">{label}</dt>
            <dd className="truncate font-mono text-[11px] text-desk-100">{value}</dd>
          </div>
        ))}
      </dl>
      <h3 className="mt-5 text-[12px] font-medium text-desk-200">关联异常（{related.length}）</h3>
      <div className="mt-2 space-y-1">
        {related.length === 0 && <p className="text-[11px] text-desk-300">该流未命中异常规则。</p>}
        {related.map((a) => (
          <button
            key={a.id}
            type="button"
            onClick={() => workbenchActions.openAnomaly(a.id)}
            className="row-hover flex w-full items-center gap-2 rounded border border-hairline px-2 py-1.5 text-left"
          >
            <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[a.severity]}`} />
            <span className="text-[11px] text-desk-100">{a.title}</span>
            <span className="ml-auto font-mono text-[10px] text-desk-300">#{a.frameIndex}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

function AnomalyView({ refId }: { refId?: string }) {
  const { anomalies, parse, contextRadius } = useWorkbench();
  const anomaly = anomalies.find((a) => a.id === refId);
  const window = useMemo(() => {
    if (!parse || !anomaly) return [];
    const center = parse.frames.findIndex((f) => f.index === anomaly.frameIndex);
    if (center < 0) return [];
    return parse.frames.slice(Math.max(0, center - contextRadius), center + contextRadius + 1);
  }, [parse, anomaly, contextRadius]);
  if (!anomaly) return <EmptyHint title="未选择异常点" hint="在左侧「异常诊断」面板中点击任意一行查看结论与证据映射。" />;

  return (
    <div className="px-6 py-5">
      <div className="flex items-center gap-2">
        <span className={`rounded border px-1.5 py-0.5 text-[10px] ${SEVERITY_CLASS[anomaly.severity]}`}>
          {SEVERITY_LABEL[anomaly.severity]}
        </span>
        <h2 className="text-[15px] font-semibold text-desk-100">{anomaly.title}</h2>
        <span className="font-mono text-[11px] text-desk-300">帧 #{anomaly.frameIndex}</span>
      </div>
      <p className="mt-2 max-w-2xl text-[12px] leading-6 text-desk-200">{anomaly.detail}</p>
      <p className="mt-2 rounded border border-hairline bg-desk-850/70 px-2.5 py-1.5 font-mono text-[11px] text-signal-300">
        证据映射：{anomaly.evidence}
      </p>
      <div className="mt-3 flex items-center gap-2">
        <button
          type="button"
          onClick={() => void workbenchActions.exportContext(anomaly.id)}
          className="rounded-md bg-signal-500 px-2.5 py-1 text-[11px] font-medium text-desk-950 transition-colors duration-200 hover:bg-signal-400"
        >
          导出上下文小 pcap（{contextRadius * 2 + 1} 帧）
        </button>
        <button
          type="button"
          onClick={() => workbenchActions.openFrame(anomaly.frameIndex)}
          className="rounded-md border border-hairline px-2.5 py-1 text-[11px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300"
        >
          查看中心帧
        </button>
      </div>
      <h3 className="mt-5 text-[12px] font-medium text-desk-200">上下文帧窗口</h3>
      <div className="mt-2 overflow-hidden rounded border border-hairline">
        <table className="w-full text-left font-mono text-[11px]">
          <thead className="bg-desk-850 text-[10px] uppercase tracking-wider text-desk-300">
            <tr>
              <th className="px-2 py-1.5">#</th>
              <th className="px-2 py-1.5">时间</th>
              <th className="px-2 py-1.5">方向</th>
              <th className="px-2 py-1.5">摘要</th>
              <th className="px-2 py-1.5">状态</th>
            </tr>
          </thead>
          <tbody>
            {window.map((frame) => (
              <tr
                key={frame.index}
                onClick={() => workbenchActions.openFrame(frame.index)}
                className={`row-hover cursor-pointer border-t border-hairline/60 ${
                  frame.index === anomaly.frameIndex ? "bg-signal-500/10 text-signal-200" : "text-desk-200"
                }`}
              >
                <td className="px-2 py-1">{frame.index}</td>
                <td className="px-2 py-1 text-desk-300">{formatTs(frame.ts)}</td>
                <td className="px-2 py-1">{frame.toDS ? "上行" : frame.fromDS ? "下行" : "—"}</td>
                <td className="truncate px-2 py-1">{frame.subtypeLabel}</td>
                <td className="px-2 py-1 text-desk-300">
                  {frame.index === anomaly.frameIndex ? "中心帧" : anomaly.relatedFrames.includes(frame.index) ? "证据帧" : "关联"}
                </td>
              </tr>
            ))}
            {window.length === 0 && (
              <tr>
                <td colSpan={5} className="px-2 py-3 text-center text-desk-300">
                  该窗口内无可展示的帧
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function FrameView({ refId }: { refId?: string }) {
  const { parse } = useWorkbench();
  const index = Number(refId);
  const frame = parse?.frames.find((f) => f.index === index);
  if (!frame) return <EmptyHint title="未选择帧" hint="在异常上下文或流详情中点击任意帧查看十六进制与协议解析。" />;
  const rows = hexDump(frame.plaintext ?? frame.bytes, 512);
  return (
    <div className="px-6 py-5">
      <h2 className="text-[15px] font-semibold text-desk-100">
        帧 #{frame.index} · {frame.subtypeLabel}
      </h2>
      <p className="mt-1 font-mono text-[11px] text-desk-300">
        {formatTs(frame.ts)} · {frame.src} → {frame.dst} · {frame.caplen}B
        {frame.rssi !== null ? ` · ${frame.rssi}dBm` : ""}
        {frame.channel !== null ? ` · CH${frame.channel}` : ""}
      </p>
      {frame.tcp && (
        <p className="mt-2 font-mono text-[11px] text-desk-200">
          TCP {frame.ip?.src}:{frame.tcp.srcPort} → {frame.ip?.dst}:{frame.tcp.dstPort} · {tcpFlagLabels(frame.tcp)} · win{" "}
          {frame.tcp.win} · len {frame.tcp.payloadLen}
        </p>
      )}
      {frame.plaintext && (
        <p className="mt-2 truncate rounded border border-hairline bg-desk-850/70 px-2 py-1 font-mono text-[11px] text-signal-300">
          {asciiPreview(frame.plaintext, 120)}
        </p>
      )}
      <div className="mt-3 overflow-hidden rounded border border-hairline">
        <table className="w-full font-mono text-[11px]">
          <tbody>
            {rows.map((row) => (
              <tr key={row.offset} className="border-t border-hairline/50">
                <td className="w-16 px-2 py-0.5 text-desk-500">{row.offset}</td>
                <td className="px-2 py-0.5 text-desk-200">{row.hex}</td>
                <td className="px-2 py-0.5 text-desk-300">{row.ascii}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td className="px-2 py-3 text-center text-desk-300">该帧未提取到可读明文内容</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ChannelView({ refId }: { refId?: string }) {
  const { channels } = useWorkbench();
  const stat = channels.find((c) => c.bssid === refId);
  if (!stat) return <EmptyHint title="未选择 BSS" hint="在左侧「信道资源」面板中点击卡片查看时间线与优化建议。" />;
  return (
    <div className="px-6 py-5">
      <div className="flex items-center gap-2">
        <h2 className="text-[15px] font-semibold text-desk-100">{stat.ssid ?? "隐藏 SSID"}</h2>
        <span className={`rounded border px-1.5 py-0.5 text-[10px] ${PRESSURE_CLASS[stat.pressure]}`}>
          {PRESSURE_LABEL[stat.pressure]}
        </span>
      </div>
      <p className="mt-1 font-mono text-[11px] text-desk-300">
        {stat.bssid} · CH{stat.channel}
      </p>
      <p className="mt-1 text-[11px] text-desk-300">
        基于帧空口时长模型估算：共监测 {formatNumber(stat.frames)} 帧，{stat.staCount} 个 STA。
      </p>
      <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {[
          ["空口占用", formatPercent(stat.airtimeRatio)],
          ["重传占比", formatPercent(stat.retryRatio)],
          ["管理帧开销", formatPercent(stat.mgmtRatio)],
          ["公平性指数 Jain", stat.jainIndex.toFixed(3)],
          ["在线 STA", String(stat.staCount)],
          ["吞吐估算", `${stat.throughputMbps.toFixed(2)} Mbps`],
          ["同频 BSS", String(stat.coChannel)],
          ["峰值占用", formatPercent(stat.timeline.length ? Math.max(...stat.timeline) : 0)],
        ].map(([label, value]) => (
          <div key={label} className="rounded-lg border border-hairline bg-desk-850/70 px-3 py-2">
            <p className="text-[10px] uppercase tracking-wider text-desk-300">{label}</p>
            <p className="mt-1 font-mono text-[13px] text-desk-100">{value}</p>
          </div>
        ))}
      </div>
      <h3 className="mt-5 text-[12px] font-medium text-desk-200">Airtime 时间线（每 500ms）</h3>
      <div className="mt-2 flex h-16 items-end gap-[2px] rounded border border-hairline bg-desk-850/60 px-2 py-1.5">
        {stat.timeline.map((value, i) => (
          <div
            key={i}
            className="flex-1 rounded-sm bg-signal-400/70"
            style={{ height: `${Math.max(3, value * 100)}%` }}
            title={formatPercent(value)}
          />
        ))}
      </div>
      <h3 className="mt-5 text-[12px] font-medium text-desk-200">优化建议</h3>
      <ul className="mt-2 space-y-1">
        {stat.suggestions.map((tip) => (
          <li key={tip} className="flex gap-2 text-[11px] leading-5 text-desk-200">
            <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-signal-400" />
            {tip}
          </li>
        ))}
      </ul>
    </div>
  );
}

function renderTab(tab: EditorTab) {
  switch (tab.kind) {
    case "overview":
      return <OverviewView />;
    case "stream":
      return <StreamView refId={tab.refId} />;
    case "anomaly":
      return <AnomalyView refId={tab.refId} />;
    case "frame":
      return <FrameView refId={tab.refId} />;
    case "channel":
      return <ChannelView refId={tab.refId} />;
    case "decrypted":
      return <DecryptedFramesView />;
    default:
      return <WelcomeView />;
  }
}

export function EditorArea() {
  const { tabs, activeTabId } = useWorkbench();
  const active = tabs.find((t) => t.id === activeTabId) ?? tabs[0];
  return (
    <section className="flex min-h-0 flex-1 flex-col bg-desk-900">
      <TabStrip />
      <div className="desk-scroll min-h-0 flex-1 overflow-auto">{active ? renderTab(active) : <WelcomeView />}</div>
    </section>
  );
}
