// ============ 左栏可折叠区块外壳：标题行常驻，内容可收起，给下方流列表腾出空间 ============
// 两种模式：
//   受控（传 open）：展开态由左栏互斥手风琴（lib/left-layout.tsx）统一管理，只允许一个面板展开；
//   非受控（不传 open）：用本地状态并按 storageKey 持久化到 localStorage，刷新后保持。
// 默认收起：多 STA 场景下左栏上方区块会挤占流列表空间，默认只留标题行。
import { useEffect, useState, type ReactNode } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';

const STORE_PREFIX = 'packetscope-collapse/';

function readCollapsed(key: string, fallback: boolean): boolean {
  try {
    const raw = localStorage.getItem(STORE_PREFIX + key);
    if (raw === null) return fallback;
    return raw === '1';
  } catch {
    return fallback;
  }
}

export function CollapsibleSection({
  storageKey,
  title,
  icon,
  meta,
  defaultCollapsed = true,
  open,
  onToggle,
  children,
}: {
  storageKey: string;
  title: string;
  icon?: ReactNode;
  /** 标题行右侧摘要（如「1 AP · 3 STA」），收起时仍可见 */
  meta?: ReactNode;
  defaultCollapsed?: boolean;
  /** 受控展开态：不传则由本组件自行管理（并按 storageKey 持久化） */
  open?: boolean;
  onToggle?: () => void;
  children: ReactNode;
}) {
  const controlled = open !== undefined;
  const [innerOpen, setInnerOpen] = useState(() => !readCollapsed(storageKey, defaultCollapsed));
  const isOpen = controlled ? open : innerOpen;

  useEffect(() => {
    if (controlled) return;
    try {
      localStorage.setItem(STORE_PREFIX + storageKey, innerOpen ? '0' : '1');
    } catch {
      /* 隐私模式下 localStorage 不可写，忽略即可 */
    }
  }, [storageKey, innerOpen, controlled]);

  const toggle = () => {
    if (controlled) onToggle?.();
    else setInnerOpen((v) => !v);
  };

  return (
    <div className="flex flex-col">
      <button
        onClick={toggle}
        aria-expanded={isOpen}
        className="flex w-full items-center gap-1.5 px-3 py-1.5 text-left transition-colors duration-150 hover:bg-accent/40"
      >
        {isOpen ? (
          <ChevronDown size={12} className="shrink-0 text-primary" />
        ) : (
          <ChevronRight size={12} className="shrink-0 text-muted-foreground" />
        )}
        {icon}
        <span className="truncate text-[11px] font-semibold tracking-wide text-muted-foreground">{title}</span>
        {meta !== undefined && (
          <span className="ml-auto shrink-0 font-hex text-[10px] text-muted-foreground">{meta}</span>
        )}
      </button>
      {isOpen && children}
    </div>
  );
}
