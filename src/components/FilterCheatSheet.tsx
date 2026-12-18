// ============ 过滤表达式字段速查：点一下示例就拼进过滤框，不用背语法 ============
// 语法真源在 lib/anomaly-filter.ts 的 KNOWN 字段表，这里只提供「可点的提示」，
// 不解析表达式，也不复制一份匹配逻辑，避免两处口径漂移。
import { useEffect, useRef, useState } from 'react';
import { HelpCircle } from 'lucide-react';
import { STATUS_LAYER_META } from '@/types/pcap';

interface Row {
  field: string;
  desc: string;
  examples: string[];
}

// 层名取契约里的 label 并剥掉后缀：'空口层'→'空口'、'管理/认证'→'管理'，
// 过滤是包含匹配，所以短写与全称都能命中同一层
const LAYER_EXAMPLES = Object.values(STATUS_LAYER_META).map(
  (m) => `layer=${m.label.replace(/\/.*$/, '').replace(/层$/, '')}`,
);

const ROWS: Row[] = [
  { field: 'sev', desc: '严重度', examples: ['sev=critical', 'sev=warning'] },
  { field: 'layer', desc: '协议层', examples: LAYER_EXAMPLES },
  { field: 'type', desc: '异常类型（中英文均可）', examples: ['type=重传', 'type=RST'] },
  { field: 'frame', desc: '问题帧号', examples: ['frame>1000'] },
  { field: 'time', desc: '发生时刻', examples: ['time>12:00:00'] },
  { field: 'text', desc: '编号/类型/结论全文', examples: ['text=超时'] },
];

export function FilterCheatSheet({ onPick }: { onPick: (expr: string) => void }) {
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);

  // 点外部或 Esc 收起：面板压在异常列表上方，常驻会挡住内容
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div ref={wrap} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-label="过滤字段速查"
        title="过滤字段速查 · 点示例即可拼入表达式"
        className={`rounded p-0.5 transition-colors duration-150 hover:bg-secondary hover:text-foreground ${
          open ? 'bg-secondary text-primary' : 'text-muted-foreground'
        }`}
      >
        <HelpCircle size={12} />
      </button>
      {open && (
        <div className="absolute right-0 top-full z-30 mt-1 w-72 rounded-md border border-border/70 bg-popover/98 p-2 shadow-xl backdrop-blur-sm">
          <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
            字段速查 · 多条件用 and / or 连接
          </p>
          <ul className="space-y-1.5">
            {ROWS.map((r) => (
              <li key={r.field} className="flex items-start gap-2">
                <span className="w-11 shrink-0 pt-px font-hex text-[10.5px] font-semibold text-primary">{r.field}</span>
                <div className="min-w-0 flex-1">
                  <p className="text-[10px] leading-snug text-muted-foreground/85">{r.desc}</p>
                  <div className="mt-0.5 flex flex-wrap gap-1">
                    {r.examples.map((ex) => (
                      <button
                        key={ex}
                        type="button"
                        onClick={() => onPick(ex)}
                        className="rounded bg-secondary/70 px-1.5 py-px font-hex text-[10px] text-foreground/90 transition-colors duration-150 hover:bg-primary/20 hover:text-primary"
                      >
                        {ex}
                      </button>
                    ))}
                  </div>
                </div>
              </li>
            ))}
          </ul>
          <p className="mt-1.5 border-t border-border/40 pt-1.5 font-hex text-[9.5px] leading-snug text-muted-foreground/70">
            也支持 == ~ != &gt; &lt; · 值含空格用引号
          </p>
        </div>
      )}
    </div>
  );
}
