// ============ 文本拖选与点击的冲突消解 ============
// 分析界面里的 MAC 允许鼠标拖选复制，但流卡片 / 异常行 / AP 行的外层都是 button：
// 用户按下鼠标拖选文本、松手时浏览器仍会向共同祖先 button 派发一次 click，
// 导致「复制 MAC」变成「切换当前选中的流/异常点」，打断连续复制。
// 这里在点击处理里判断是否存在非折叠文本选区，有则视为复制动作，吞掉这次 click。

/** 当前是否存在非折叠的文本选区（选区内容非空白） */
export function hasTextSelection(): boolean {
  if (typeof window === 'undefined') return false;
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed) return false;
  return sel.toString().trim().length > 0;
}

/**
 * 包装点击回调：用户刚拖选完文本时跳过本次点击。
 * 双击选中单词后再单击，浏览器会先清空选区，因此正常点击不受影响。
 */
export function onClickUnlessSelecting(fn: () => void): () => void {
  return () => {
    if (hasTextSelection()) {
      if (import.meta.env.DEV) console.log('[text-selection] 检测到文本选区，跳过本次行选中');
      return;
    }
    fn();
  };
}
