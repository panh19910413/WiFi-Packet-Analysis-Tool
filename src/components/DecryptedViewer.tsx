// ============ 已解密帧明文查看器（摘要 / hex / ascii 可折叠）============
import { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Download, EyeOff, LockKeyholeOpen, ShieldQuestion } from 'lucide-react';
import type { PcapFrame } from '@/types/pcap';
import { useAnalysis } from '@/lib/analysis-store';
import { buildDecryptedPcap } from '@/lib/decrypted-export';
import { outputArtifact } from '@/lib/output-store';
import { VirtualList } from '@/components/VirtualList';

type Mode = 'ascii' | 'hex';

/** 按行切分 hex/ascii 文本（由 store 侧生成，每行一条） */
function toLines(text: string | undefined): string[] {
  if (!text) return [];
  return text.split('\n').filter((l) => l.trim().length > 0);
}

function FrameRow({ frame }: { frame: PcapFrame }) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<Mode>('ascii');

  const lines = useMemo(
    () => toLines(mode === 'ascii' ? frame.decAscii : frame.decHex),
    [mode, frame.decAscii, frame.decHex],
  );

  return (
    <div className="rounded border border-border/60 bg-card/50">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left transition-colors duration-150 hover:bg-secondary/60"
      >
        {open ? (
          <ChevronDown size={13} className="shrink-0 text-primary" />
        ) : (
          <ChevronRight size={13} className="shrink-0 text-muted-foreground" />
        )}
        <span className="font-hex shrink-0 text-[11px] text-muted-foreground">#{frame.index}</span>
        <span className="truncate text-[12px] font-medium text-foreground">
          {frame.decSummary ?? `帧 #${frame.index}`}
        </span>
        <span className="ml-auto flex shrink-0 items-center gap-1.5">
          <span className="font-hex text-[10.5px] text-emerald-400/90">
            {frame.srcIP && frame.dstIP ? `${frame.srcIP} → ${frame.dstIP}` : frame.apMac ?? ''}
          </span>
          <LockKeyholeOpen size={12} className="text-emerald-400" />
        </span>
      </button>

      {open && (
        <div className="border-t border-border/50 px-2.5 py-2">
          {lines.length === 0 ? (
            <p className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
              <ShieldQuestion size={12} /> 该帧未提取到可读明文内容
            </p>
          ) : (
            <>
              <div className="mb-1.5 flex items-center gap-1">
                {(['ascii', 'hex'] as const).map((m) => (
                  <button
                    key={m}
                    onClick={() => setMode(m)}
                    className={`rounded px-2 py-0.5 text-[10.5px] font-medium uppercase tracking-wide transition-colors duration-150 ${
                      mode === m
                        ? 'bg-primary/15 text-primary ring-1 ring-primary/40'
                        : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
                    }`}
                  >
                    {m}
                  </button>
                ))}
                <span className="ml-auto font-hex text-[10px] text-muted-foreground">{lines.length} 行</span>
              </div>
              <pre
                className={`thin-scroll max-h-56 overflow-auto rounded bg-background/80 p-2 leading-[1.55] ${
                  mode === 'hex' ? 'font-hex text-[11px]' : 'font-hex text-[11.5px]'
                }`}
              >
                {lines.map((l, i) => (
                  <div key={i} className="whitespace-pre text-foreground/90 hover:bg-primary/5">
                    {l}
                  </div>
                ))}
              </pre>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export function DecryptedViewer() {
  const { state } = useAnalysis();
  const [exporting, setExporting] = useState(false);
  const [exportMsg, setExportMsg] = useState<string | null>(null);

  // 解密是就地标注帧对象（ccmp-run 直接写 f.decrypted / decAscii），frames 数组引用不变；
  // 只依赖 state.frames 时解密完成后这里永远算出 0 帧，界面表现为「已解密 6/6 但列表为空」。
  // decryptedCount 每批都会变，用它当变更信号，避免为几百 MB 的 frames 做整份拷贝。
  const decrypted = useMemo(
    () => state.frames.filter((f) => f.decrypted).sort((a, b) => a.index - b.index),
    [state.frames, state.decryption.decryptedCount],
  );

  // 覆盖面上的「暂不支持」必须显式说出来，否则用户只会看到「0 帧」并误以为是解密失败
  const coverage = useMemo(() => {
    let wpa3Bss = 0;
    let tkip = 0;
    let gtk = 0;
    for (const f of state.frames) {
      if (f.security === 'wpa3' || f.security === 'wpa2-wpa3' || f.security === 'owe') wpa3Bss++;
      if (f.decKeySource === 'tkip') tkip++;
      if (f.decKeySource === 'gtk') gtk++;
    }
    return { wpa3Bss, tkip, gtk, ptk: decrypted.length - tkip - gtk };
  }, [state.frames, decrypted.length, state.decryption.decryptedCount]);

  // 排查用：列表条数应与顶栏「已解密 N/M」和已装密钥对数自洽，三者不一致即为取数口径问题
  useEffect(() => {
    if (import.meta.env.DEV) {
      console.info(
        `[decrypted-viewer] 明文帧=${decrypted.length} 密钥对=${state.decryption.installed.length} 计数=${state.decryption.decryptedCount}/${state.decryption.encryptedTotal}`,
      );
    }
  }, [decrypted.length, state.decryption.installed.length, state.decryption.decryptedCount, state.decryption.encryptedTotal]);

  async function onExport() {
    if (exporting) return;
    setExporting(true);
    setExportMsg(null);
    try {
      const res = await buildDecryptedPcap(state);
      if (!res) {
        setExportMsg('没有可导出的解密帧（明文重解失败或会话已失效，请重新应用密钥）');
        return;
      }
      const base = (state.summary?.fileName ?? 'capture').replace(/\.(pcap|pcapng|cap)$/i, '');
      const out = await outputArtifact(res.blob, `${base}_decrypted.pcap`, 'decrypted-pcap');
      setExportMsg(out.mode === 'written' ? `已写入「${out.fileName}」共 ${res.count} 帧` : `已下载 ${res.count} 帧明文 pcap`);
    } catch (e) {
      console.error('[decrypted-export] failed', e);
      setExportMsg('导出失败，请重试');
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="flex shrink-0 items-center gap-2 border-b border-border/60 bg-card/40 px-3 py-2">
        <LockKeyholeOpen size={14} className="text-emerald-400" />
        <h2 className="text-[12.5px] font-semibold tracking-wide">解密明文帧</h2>
        <span className="font-hex rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10.5px] text-emerald-400 ring-1 ring-emerald-500/30">
          {decrypted.length}
        </span>
        <span className="ml-auto text-[10.5px] text-muted-foreground">点击行展开 hex / ascii</span>
        <button
          onClick={onExport}
          disabled={!decrypted.length || exporting}
          title="把全部解密明文重封装为 Ethernet pcap，走结果输出目录"
          className="flex shrink-0 items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] font-medium text-emerald-400 transition-colors duration-150 hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Download size={12} />
          {exporting ? '导出中…' : '导出明文 pcap'}
        </button>
      </header>

      {coverage.wpa3Bss > 0 && (
        <p className="shrink-0 border-b border-border/50 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-400/90">
          抓到 {coverage.wpa3Bss} 个 WPA3-SAE / OWE 相关帧：已识别加密体制，SAE 握手不参与离线解密，
          这部分不计入「解密失败」。
        </p>
      )}

      {decrypted.length > 0 && (
        <p className="shrink-0 border-b border-border/50 bg-card/30 px-3 py-1 text-[10.5px] text-muted-foreground">
          密钥来源：成对密钥 {coverage.ptk} 帧 · 组密钥 GTK {coverage.gtk} 帧 · TKIP {coverage.tkip} 帧
        </p>
      )}

      {exportMsg && (
        <p className="shrink-0 border-b border-border/50 bg-card/30 px-3 py-1.5 text-[11px] text-emerald-400/90">{exportMsg}</p>
      )}

      <VirtualList
        items={decrypted}
        itemHeight={38}
        className="thin-scroll min-h-0 flex-1 overflow-y-auto p-2.5"
        empty={
          <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center">
            <EyeOff size={22} className="text-muted-foreground/60" />
            <p className="text-[12px] text-muted-foreground">
              暂无解密帧。在左侧密钥面板录入 AP 的 SSID + 口令（或 PMK），并确保抓包中包含完整 EAPOL 四次握手后即可自动解密。
            </p>
            <p className="text-[11px] text-muted-foreground/70">
              加密帧总数：{state.decryption.encryptedTotal} · 已安装密钥对：{state.decryption.installed.length}
            </p>
          </div>
        }
        renderItem={(f) => (
          <div className="mb-1.5">
            <FrameRow frame={f} />
          </div>
        )}
      />
    </div>
  );
}
