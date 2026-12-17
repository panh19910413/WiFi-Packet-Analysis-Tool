/**
 * 解密明文帧视图：列出已解密的 802.11 数据帧，支持 ascii / hex 切换与行展开。
 * 依赖：@/lib/store（useWorkbench / workbenchActions）、@/lib/format
 */
import { Fragment, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Unlock } from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { asciiPreview, formatTs, hexDump } from "@/lib/format";

type Mode = "ascii" | "hex";

export function DecryptedFramesView() {
  const { parse, decrypt } = useWorkbench();
  const [mode, setMode] = useState<Mode>("ascii");
  const [expanded, setExpanded] = useState<number | null>(null);

  const frames = useMemo(
    () => (parse?.frames ?? []).filter((frame) => frame.decrypted && frame.plaintext),
    [parse],
  );

  if (!parse) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 text-center">
        <Unlock size={22} className="text-desk-500" />
        <p className="text-[13px] text-desk-200">暂无抓包</p>
        <p className="max-w-sm text-[11px] leading-5 text-desk-300">先导入 .pcap / .pcapng 或载入演示抓包。</p>
      </div>
    );
  }

  return (
    <div className="px-6 py-5">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-[15px] font-semibold text-desk-100">解密明文帧</h2>
        <span className="font-mono text-[11px] text-desk-300">
          加密帧总数：{decrypt.encryptedFrames} · 已解密：{decrypt.decryptedFrames}
        </span>
        <div className="ml-auto flex items-center gap-0.5 rounded-md border border-hairline bg-desk-850 p-0.5">
          {(["ascii", "hex"] as Mode[]).map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => setMode(option)}
              className={`rounded px-2 py-0.5 font-mono text-[10px] uppercase transition-colors duration-200 ${
                mode === option ? "bg-signal-500/15 text-signal-300" : "text-desk-300 hover:text-desk-100"
              }`}
            >
              {option}
            </button>
          ))}
        </div>
      </div>
      <p className="mt-1 text-[11px] text-desk-300">点击行展开查看完整载荷；未解密的加密帧不会出现在此列表。</p>

      {frames.length === 0 ? (
        <div className="mt-6 rounded-lg border border-dashed border-hairline px-4 py-8 text-center">
          <p className="text-[12px] text-desk-200">暂无解密帧</p>
          <p className="mt-1 text-[11px] leading-5 text-desk-300">
            在左侧密钥面板录入 SSID 与密码，或载入演示抓包查看效果。
          </p>
        </div>
      ) : (
        <div className="mt-3 overflow-hidden rounded border border-hairline">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="bg-desk-850 text-[10px] uppercase tracking-wider text-desk-300">
              <tr>
                <th className="w-6 px-2 py-1.5" />
                <th className="px-2 py-1.5">#</th>
                <th className="px-2 py-1.5">时间</th>
                <th className="px-2 py-1.5">方向</th>
                <th className="px-2 py-1.5">载荷预览</th>
                <th className="px-2 py-1.5">长度</th>
              </tr>
            </thead>
            <tbody>
              {frames.map((frame) => {
                const open = expanded === frame.index;
                const payload = frame.plaintext ?? new Uint8Array();
                return (
                  <Fragment key={frame.index}>
                    <tr
                      onClick={() => setExpanded(open ? null : frame.index)}
                      className="row-hover cursor-pointer border-t border-hairline/60 text-desk-200"
                    >
                      <td className="px-2 py-1 text-desk-500">
                        {open ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
                      </td>
                      <td className="px-2 py-1">{frame.index}</td>
                      <td className="px-2 py-1 text-desk-300">{formatTs(frame.ts)}</td>
                      <td className="px-2 py-1">{frame.toDS ? "上行" : frame.fromDS ? "下行" : "—"}</td>
                      <td className="max-w-[420px] truncate px-2 py-1 text-signal-300">
                        {mode === "ascii" ? asciiPreview(payload, 96) : hexDump(payload, 32)[0]?.hex ?? "—"}
                      </td>
                      <td className="px-2 py-1 text-desk-300">{payload.length}B</td>
                    </tr>
                    {open && (
                      <tr key={`${frame.index}-detail`} className="border-t border-hairline/40 bg-desk-850/60">
                        <td colSpan={6} className="px-3 py-2">
                          <div className="mb-1 flex items-center gap-2 text-[10px] text-desk-300">
                            <span>{frame.src} → {frame.dst}</span>
                            <button
                              type="button"
                              onClick={() => workbenchActions.openFrame(frame.index)}
                              className="ml-auto rounded border border-hairline px-1.5 py-0.5 text-[10px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300"
                            >
                              查看帧详情
                            </button>
                          </div>
                          <pre className="desk-scroll max-h-56 overflow-auto whitespace-pre-wrap break-all rounded bg-desk-900 px-2 py-1.5 text-[10px] leading-4 text-desk-200">
                            {mode === "ascii"
                              ? asciiPreview(payload, 2048)
                              : hexDump(payload, 2048)
                                  .map((row) => `${row.offset}  ${row.hex}  ${row.ascii}`)
                                  .join("\n")}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
