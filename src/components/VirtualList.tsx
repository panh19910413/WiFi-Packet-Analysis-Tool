// ============ 轻量定高虚拟列表（零依赖）：万级条目仅渲染可视窗口 DOM ============
import { Fragment, useCallback, useEffect, useRef, useState, type ReactNode } from 'react';

export interface VirtualListProps<T> {
  items: T[];
  itemHeight: number;          // 固定行高（px），调用方需保证 CSS 高度一致
  className?: string;          // 滚动容器样式
  overscan?: number;           // 视口外预渲染行数
  empty?: ReactNode;           // 空态内容（非虚拟，直接渲染）
  /** 变化时把滚动位置重置到顶部（切换筛选范围/搜索词后不应停留在旧位置） */
  resetKey?: string;
  renderItem: (item: T, index: number) => ReactNode;
}

export function VirtualList<T>({ items, itemHeight, className = '', overscan = 6, empty, resetKey = '', renderItem }: VirtualListProps<T>) {
  const ref = useRef<HTMLDivElement>(null);
  const [range, setRange] = useState({ top: 0, bottom: 40 });

  const recompute = useCallback(() => {
    const el = ref.current;
    if (!el) return;
    const start = Math.max(0, Math.floor(el.scrollTop / itemHeight) - overscan);
    // clientHeight 为 0（容器尚未布局完成，如窄屏下被排到首屏之外）时，
    // 不能退化成「渲染全部行」——那会让万级异常点一次性建 DOM。
    // 此时按一个保守窗口渲染，等 ResizeObserver 拿到真实高度后再校正。
    const viewH = el.clientHeight || itemHeight * 12;
    const visible = Math.ceil(viewH / itemHeight) + overscan * 2;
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

  // 切换筛选范围 / 搜索词后滚动位置必须归零：容器复用同一个 DOM 节点，
  // 不重置会停在上一份列表的 scrollTop（甚至超出新列表总高度），用户看到的是空白。
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const prev = el.scrollTop;
    if (prev <= 0) return;
    el.scrollTop = 0;
    if (import.meta.env.DEV) console.log(`[VirtualList] resetKey 变化（${resetKey}）：滚动位置 ${prev}px → 0px`);
    recompute();
  }, [resetKey, recompute]);

  if (!items.length && empty) return <div className={className}>{empty}</div>;
  const slice = items.slice(range.top, range.bottom);
  // 虚拟列表按绝对索引做 key：滚动时行内容复用、不重建 DOM，避免 React 报「缺少唯一 key」
  // 结构：滚动容器 → 撑高 spacer（撑出总滚动高度）→ 行层（translateY 定位到窗口起点）
  // 行层必须留在正常文档流内、只用 transform 位移：
  //   - position:absolute 相对滚动容器定位时，绝对定位元素不参与滚动，会逃出 overflow 裁切，
  //     溢出到下方兄弟元素上（曾出现异常表末行压住批量导出条）；
  //   - position:sticky + height:0 的裁切盒高度为 0，同样不裁切。
  // 留在文档流内时，行层顶部 = 窗口起点，超出滚动视口的部分由滚动容器正常裁掉。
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
