// ============ 轻量定高虚拟列表（零依赖）：万级条目仅渲染可视窗口 DOM ============
import { Fragment, useCallback, useEffect, useRef, useState, type ReactNode } from 'react';

export interface VirtualListProps<T> {
  items: T[];
  itemHeight: number;          // 固定行高（px），调用方需保证 CSS 高度一致
  className?: string;          // 滚动容器样式
  overscan?: number;           // 视口外预渲染行数
  empty?: ReactNode;           // 空态内容（非虚拟，直接渲染）
  renderItem: (item: T, index: number) => ReactNode;
}

export function VirtualList<T>({ items, itemHeight, className = '', overscan = 6, empty, renderItem }: VirtualListProps<T>) {
  const ref = useRef<HTMLDivElement>(null);
  const [range, setRange] = useState({ top: 0, bottom: 40 });

  const recompute = useCallback(() => {
    const el = ref.current;
    if (!el) return;
    const start = Math.max(0, Math.floor(el.scrollTop / itemHeight) - overscan);
    const visible = Math.ceil(el.clientHeight / itemHeight) + overscan * 2;
    setRange((prev) => {
      const end = Math.min(items.length, start + visible);
      return prev.top === start && prev.bottom === end ? prev : { top: start, bottom: end };
    });
  }, [items.length, itemHeight, overscan]);

  useEffect(() => {
    recompute();
    const el = ref.current;
    if (!el) return;
    const onScroll = () => requestAnimationFrame(recompute);
    el.addEventListener('scroll', onScroll, { passive: true });
    const ro = new ResizeObserver(recompute);
    ro.observe(el);
    return () => { el.removeEventListener('scroll', onScroll); ro.disconnect(); };
  }, [recompute]);

  if (!items.length && empty) return <div className={className}>{empty}</div>;

  const slice = items.slice(range.top, range.bottom);
  // 虚拟列表按绝对索引做 key：滚动时行内容复用、不重建 DOM，避免 React 报「缺少唯一 key」
  return (
    <div ref={ref} className={className}>
      <div style={{ height: items.length * itemHeight, position: 'relative' }}>
        <div style={{ transform: `translateY(${range.top * itemHeight}px)` }}>
          {slice.map((it, i) => (
            <Fragment key={range.top + i}>{renderItem(it, range.top + i)}</Fragment>
          ))}
        </div>
      </div>
    </div>
  );
}
