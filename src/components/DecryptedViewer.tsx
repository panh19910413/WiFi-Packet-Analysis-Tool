// ============ 已解密帧明文查看器（摘要 / hex / ascii 可折叠）============
import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, EyeOff, LockKeyholeOpen, ShieldQuestion } from 'lucide-react';
import type { PcapFrame } from '@/types/pcap';
import { useAnalysis } from '@/lib/analysis-store';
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

  const decrypted = useMemo(
    () => state.frames.filter((f) => f.decrypted).sort((a, b) => a.index - b.index),
    [state.frames],
  );

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="flex shrink-0 items-center gap-2 border-b border-border/60 bg-card/40 px-3 py-2">
        <LockKeyholeOpen size={14} className="text-emerald-400" />
        <h2 className="text-[12.5px] font-semibold tracking-wide">解密明文帧</h2>
        <span className="font-hex rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10.5px] text-emerald-400 ring-1 ring-emerald-500/30">
          {decrypted.length}
        </span>
        <span className="ml-auto text-[10.5px] text-muted-foreground">点击行展开 hex / ascii</span>
      </header>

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
