/**
 * 底部状态栏：文件 / 帧数 / 链路层 / 异常统计 / 解密状态 / 视图提示
 */
import { useWorkbench, workbenchActions } from "@/lib/store";
import { formatBytes, formatNumber } from "@/lib/format";
import { AlertTriangle, CheckCircle2, Database, GitBranch, Lock, LockOpen, Radio, ShieldAlert } from "lucide-react";

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <span className="flex items-center gap-1.5 whitespace-nowrap">
      <span className="text-desk-500">{label}</span>
      <span className={tone ?? "text-desk-200"}>{value}</span>
    </span>
  );
}

export function StatusBar() {
  const { parse, anomalies, streams, decrypt, view, loading } = useWorkbench();

  const critical = anomalies.filter((a) => a.severity === "critical").length;
  const warning = anomalies.filter((a) => a.severity === "warning").length;

  return (
    <footer className="flex h-6 shrink-0 items-center gap-4 border-t border-hairline bg-desk-850 px-3 font-mono text-[10.5px] text-desk-300">
      <span className="flex items-center gap-1.5 text-signal-300">
        <Radio size={11} />
        PacketScope
      </span>

      <span className="flex items-center gap-1.5">
        <GitBranch size={11} className="text-desk-500" />
        feat/desktop-refactor
      </span>

      <span className="h-3 w-px bg-hairline" />

      {parse ? (
        <>
          <Stat label="文件" value={parse.fileName} />
          <Stat label="帧" value={formatNumber(parse.frames.length)} />
          <Stat label="大小" value={formatBytes(parse.fileSize)} />
          <Stat label="链路层" value={parse.linkTypeName} />
          <Stat label="流" value={formatNumber(streams.length)} />
        </>
      ) : (
        <span className="flex items-center gap-1.5 text-desk-500">
          <Database size={11} /> 未打开抓包 · 拖入 .pcap / .pcapng 即可分析
        </span>
      )}

      <div className="ml-auto flex items-center gap-4">
        {parse && (
          <>
            <span className="flex items-center gap-1.5">
              <AlertTriangle size={11} className={critical > 0 ? "text-rose-400" : "text-desk-500"} />
              <span className={critical > 0 ? "text-rose-300" : "text-desk-300"}>严重 {critical}</span>
              <span className="text-desk-500">/</span>
              <span className={warning > 0 ? "text-amber-300" : "text-desk-300"}>警告 {warning}</span>
            </span>

            <span className="flex items-center gap-1.5">
              {decrypt.decryptedFrames > 0 ? (
                <LockOpen size={11} className="text-emerald-400" />
              ) : (
                <Lock size={11} className="text-desk-500" />
              )}
              <span className={decrypt.decryptedFrames > 0 ? "text-emerald-300" : "text-desk-300"}>
                解密 {decrypt.decryptedFrames}/{decrypt.encryptedFrames}
              </span>
            </span>

            {decrypt.handshakeFound ? (
              <span className="flex items-center gap-1 text-emerald-300">
                <CheckCircle2 size={11} /> 四次握手
              </span>
            ) : (
              <span className="flex items-center gap-1 text-desk-500">
                <ShieldAlert size={11} /> 无握手
              </span>
            )}
          </>
        )}

        <button
          type="button"
          onClick={() => workbenchActions.setView(view)}
          className="rounded px-1.5 py-0.5 text-desk-300 transition-colors duration-200 hover:bg-desk-700 hover:text-signal-300"
          title="当前视图"
        >
          {loading ? "解析中…" : `视图 · ${view}`}
        </button>

        <span className="text-desk-500">本地解析 · 数据不出本机</span>
      </div>
    </footer>
  );
}
