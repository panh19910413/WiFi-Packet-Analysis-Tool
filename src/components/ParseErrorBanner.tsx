// ============ 解析失败横幅：会话已存在时再次拖入损坏文件也必须给出可见反馈 ============
// 原先 parseError 只在 DropZone（无会话态）内渲染，已有会话时再拖入坏文件会完全静默。
import { CircleAlert, X } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';

export function ParseErrorBanner() {
  const { state, dispatch } = useAnalysis();
  if (!state.parseError) return null;
  return (
    <div
      role="alert"
      className="flex shrink-0 items-start gap-2 border-b border-red-500/40 bg-red-500/10 px-3 py-2 text-[11.5px] text-red-300"
    >
      <CircleAlert size={13} className="mt-px shrink-0" />
      <div className="min-w-0 flex-1">
        <p className="font-semibold">文件解析失败，当前会话内容未改变</p>
        <p className="mt-0.5 break-all font-hex text-[11px] text-red-300/80">{state.parseError}</p>
      </div>
      <button
        onClick={() => dispatch({ type: 'DISMISS_PARSE_ERROR' })}
        aria-label="关闭解析失败提示"
        className="shrink-0 rounded p-0.5 transition-colors duration-150 hover:bg-red-500/20 hover:text-red-200"
      >
        <X size={13} />
      </button>
    </div>
  );
}
