// ============ 测试数据 demo 库：典型异常场景 pcap 卡片网格（载入分析 / 下载）============
import { Download, FlaskConical, MousePointerClick } from 'lucide-react';
import { DEMO_SCENARIOS } from '@/lib/demo-library';
import { FRAME_STATUS_META, type FrameStatus } from '@/types/pcap';

export function DemoLibraryPanel({ onPick, onDownload }: { onPick: (id: string) => void; onDownload: (id: string) => void }) {
  return (
    <div className="w-full">
      <div className="mb-2.5 flex items-center gap-1.5 text-[12px] font-semibold text-muted-foreground">
        <FlaskConical size={13} className="text-primary" />
        典型异常测试数据库 · 点击场景直接载入分析，或下载 pcap 留存
      </div>
      <div className="thin-scroll grid max-h-[46vh] grid-cols-1 gap-2 overflow-y-auto pr-1 sm:grid-cols-2">
        {DEMO_SCENARIOS.map((sc) => (
          <div
            key={sc.id}
            className="group flex flex-col rounded border border-border/60 bg-card/70 p-3 transition-colors duration-150 hover:border-primary/50 hover:bg-card"
          >
            <p className="text-[12.5px] font-bold leading-tight text-foreground">{sc.name}</p>
            <p className="mt-1 line-clamp-2 text-[11px] leading-snug text-muted-foreground">{sc.desc}</p>
            <div className="mt-1.5 flex flex-wrap gap-1">
              {sc.highlights.length ? (
                sc.highlights.map((h) => {
                  const m = FRAME_STATUS_META[h as FrameStatus];
                  return (
                    <span key={h} className="rounded px-1.5 py-px text-[9.5px] font-semibold" style={{ color: m.color, background: m.bg }}>
                      {m.label}
                    </span>
                  );
                })
              ) : (
                <span className="rounded bg-secondary/70 px-1.5 py-px text-[9.5px] font-semibold text-muted-foreground">基线环境</span>
              )}
            </div>
            <p className="mt-1 flex items-start gap-1 text-[10px] leading-snug text-muted-foreground/80">
              <MousePointerClick size={10} className="mt-px shrink-0 text-primary/70" />
              {sc.hint}
            </p>
            <div className="mt-2.5 flex items-center gap-2">
              <button
                type="button"
                onClick={() => onPick(sc.id)}
                className="flex flex-1 items-center justify-center gap-1.5 rounded bg-primary px-2.5 py-1.5 text-[11.5px] font-semibold text-primary-foreground transition-colors duration-150 hover:bg-primary/85"
              >
                载入分析
              </button>
              <button
                type="button"
                onClick={() => onDownload(sc.id)}
                title={`下载 ${sc.fileName}`}
                className="flex items-center gap-1 rounded border border-border/70 bg-background/60 px-2.5 py-1.5 text-[11px] text-muted-foreground transition-colors duration-150 hover:border-primary/50 hover:text-foreground"
              >
                <Download size={12} className="text-primary" />
                pcap
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
