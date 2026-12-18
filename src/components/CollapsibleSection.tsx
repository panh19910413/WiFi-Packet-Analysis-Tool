// ============ 左栏可折叠区块外壳：标题行常驻，内容可收起，给下方流列表腾出空间 ============
// 折叠状态按 storageKey 持久化到 localStorage（packetscope-collapse/<key>），刷新后保持。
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
  children,
}: {
  storageKey: string;
  title: string;
  icon?: ReactNode;
  /** 标题行右侧摘要（如「1 AP · 3 STA」），收起时仍可见 */
  meta?: ReactNode;
  defaultCollapsed?: boolean;
  children: ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(() => readCollapsed(storageKey, defaultCollapsed));

  useEffect(() => {
    try {
      localStorage.setItem(STORE_PREFIX + storageKey, collapsed ? '1' : '0');
    } catch {
      /* 隐私模式下 localStorage 不可写，忽略即可 */
    }
  }, [storageKey, collapsed]);

  return (
    <div className="flex flex-col">
      <button
        onClick={() => setCollapsed((v) => !v)}
        aria-expanded={!collapsed}
        className="flex w-full items-center gap-1.5 px-3 py-1.5 text-left transition-colors duration-150 hover:bg-accent/40"
      >
        {collapsed ? (
          <ChevronRight size={12} className="shrink-0 text-muted-foreground" />
        ) : (
          <ChevronDown size={12} className="shrink-0 text-primary" />
        )}
        {icon}
        <span className="truncate text-[11px] font-semibold tracking-wide text-muted-foreground">{title}</span>
        {meta !== undefined && (
          <span className="ml-auto shrink-0 font-hex text-[10px] text-muted-foreground">{meta}</span>
        )}
      </button>
      {!collapsed && children}
    </div>
  );
}
