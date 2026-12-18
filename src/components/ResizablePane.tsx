// ============ 可拖拽调宽的分栏：拖拽手柄调整宽度，双击复位，宽度持久化到 localStorage ============
import { useCallback, useEffect, useRef, useState } from 'react';

interface Props {
  /** localStorage 键名，用于跨会话记住用户拖出的宽度 */
  storageKey: string;
  /** 初始宽度（px） */
  initial: number;
  min: number;
  max: number;
  /** 手柄所在侧：right 表示被调宽的元素在左、手柄在右 */
  side?: 'right' | 'left';
  className?: string;
  children: React.ReactNode;
}

function readWidth(key: string, initial: number, min: number, max: number) {
  try {
    const v = Number(localStorage.getItem(key));
    if (Number.isFinite(v) && v >= min && v <= max) return v;
  } catch { /* 隐私模式下 localStorage 不可用，回退默认值 */ }
  return initial;
}

export function ResizablePane({ storageKey, initial, min, max, side = 'right', className, children }: Props) {
  const [width, setWidth] = useState(() => readWidth(storageKey, initial, min, max));
  const [dragging, setDragging] = useState(false);
  const startRef = useRef({ x: 0, w: 0 });

  // 拖拽期间在 window 上监听，避免鼠标移出手柄后丢失移动事件
  useEffect(() => {
    if (!dragging) return;
    const onMove = (e: MouseEvent) => {
      const dx = e.clientX - startRef.current.x;
      const next = side === 'right' ? startRef.current.w + dx : startRef.current.w - dx;
      setWidth(Math.min(max, Math.max(min, next)));
    };
    const onUp = () => setDragging(false);
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
  }, [dragging, min, max, side]);

  // 宽度变化后落盘（拖拽结束才写，避免高频写 localStorage）
  useEffect(() => {
    if (dragging) return;
    try { localStorage.setItem(storageKey, String(Math.round(width))); } catch { /* 忽略配额/隐私模式错误 */ }
  }, [width, dragging, storageKey]);

  const reset = useCallback(() => setWidth(initial), [initial]);

  // 宽度只在 xl（≥1280px，三栏并排）生效：窄屏是单列堆叠布局，
  // 若仍写死 width=300px，左栏只占 300px、右侧留出一大块空白。
  return (
    <div
      className={`relative flex min-h-0 w-full xl:w-[var(--pane-w)] ${className ?? ''}`}
      style={{ '--pane-w': `${width}px` } as React.CSSProperties}
    >
      <div className="min-w-0 flex-1 overflow-hidden">{children}</div>
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label="拖拽调整宽度，双击复位"
        title="拖拽调整宽度 · 双击复位"
        onMouseDown={(e) => {
          e.preventDefault();
          startRef.current = { x: e.clientX, w: width };
          setDragging(true);
        }}
        onDoubleClick={reset}
        className={`group absolute inset-y-0 z-10 hidden w-1.5 cursor-col-resize xl:block ${side === 'right' ? '-right-0.5' : '-left-0.5'}`}
      >
        <span
          className={`absolute inset-y-0 left-1/2 w-px -translate-x-1/2 transition-colors duration-150 ${
            dragging ? 'bg-primary' : 'bg-transparent group-hover:bg-primary/60'
          }`}
        />
      </div>
    </div>
  );
}
