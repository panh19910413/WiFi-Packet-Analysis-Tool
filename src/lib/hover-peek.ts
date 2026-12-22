// ============ 悬停速览的定时器与单例协调 ============
// 排障现场中栏出现的「文字重影」不是 GPU 拖影：多张 FramePeek 卡同时留在 DOM 里互相叠压。
// 两个成因都在悬停逻辑里：
// ① 指针进入时 set 的 150ms 定时器句柄被丢弃，指针提前移出也没有 clearTimeout，
//    定时器到点仍然把卡片点亮；而指针早已离开、不会再有 mouseleave 来关掉它 —— 卡片永久残留；
// ② 每个 FramePeek 各自持 show，没有全局互斥，多张卡可以同时存活。
// 这里把「延迟打开 + 移出取消 + 同一时刻只留一张」收敛成不依赖 React 的小模块，便于直接回归验证。

/** 悬停多久后才浮出速览卡；快速划过不应触发 */
export const PEEK_DELAY_MS = 150;

type Listener = () => void;

let activeId: string | null = null;
let pending: { id: string; timer: ReturnType<typeof setTimeout> } | null = null;
const listeners = new Set<Listener>();

function emit(): void {
  for (const listener of listeners) listener();
}

/** 供 useSyncExternalStore 订阅活跃卡变化 */
export function subscribePeek(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** 当前被点亮的卡片 id；null 表示没有卡片显示 */
export function peekActiveId(): string | null {
  return activeId;
}

/** 清掉排队中的定时器；传了 id 就只清属于该宿主的那个 */
function clearPending(id?: string): boolean {
  if (!pending) return false;
  if (id !== undefined && pending.id !== id) return false;
  clearTimeout(pending.timer);
  pending = null;
  return true;
}

/**
 * 指针进入：先收起别的卡，再延迟打开自己。
 * 已有卡打开时立刻收起，避免旧卡在 150ms 窗口里继续与新卡叠压。
 */
export function requestPeek(id: string, delay = PEEK_DELAY_MS): void {
  clearPending();
  if (activeId === id) return;
  const closed = activeId;
  if (activeId !== null) {
    activeId = null;
    emit();
  }
  pending = {
    id,
    timer: setTimeout(() => {
      pending = null;
      activeId = id;
      emit();
    }, delay),
  };
  if (import.meta.env.DEV) {
    console.log(`[frame-peek] 排队 id=${id} 延迟=${delay}ms 收起=${closed ?? '无'}`);
  }
}

/** 指针移出：排队中的定时器必须清掉（残影的直接成因），已打开的卡同步收起 */
export function releasePeek(id: string): void {
  const cancelled = clearPending(id);
  const closed = activeId === id;
  if (closed) {
    activeId = null;
    emit();
  }
  if (import.meta.env.DEV && (cancelled || closed)) {
    console.log(`[frame-peek] 移出 id=${id} 清定时器=${cancelled} 收起=${closed}`);
  }
}

/** 仅测试用：把模块态复位，避免用例之间互相污染 */
export function resetPeekState(): void {
  clearPending();
  activeId = null;
  listeners.clear();
}
