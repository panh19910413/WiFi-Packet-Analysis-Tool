// 悬停速览的定时器与单例协调回归：中栏「文字重影」= 定时器没取消 + 多张卡同时存活。
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  PEEK_DELAY_MS,
  peekActiveId,
  releasePeek,
  requestPeek,
  resetPeekState,
  subscribePeek,
} from '@/lib/hover-peek';

describe('悬停速览：延迟打开', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    resetPeekState();
  });
  afterEach(() => {
    vi.useRealTimers();
    resetPeekState();
  });

  it('进入后要等满延迟才点亮', () => {
    requestPeek('a');
    expect(peekActiveId()).toBeNull();
    vi.advanceTimersByTime(PEEK_DELAY_MS - 1);
    expect(peekActiveId()).toBeNull();
    vi.advanceTimersByTime(1);
    expect(peekActiveId()).toBe('a');
  });

  it('延迟内移出：定时器必须被清掉，之后不再点亮（残影根因）', () => {
    requestPeek('a');
    vi.advanceTimersByTime(80);
    releasePeek('a');
    vi.advanceTimersByTime(PEEK_DELAY_MS * 4);
    expect(peekActiveId()).toBeNull();
  });

  it('已打开后移出：卡片收起', () => {
    requestPeek('a');
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    expect(peekActiveId()).toBe('a');
    releasePeek('a');
    expect(peekActiveId()).toBeNull();
  });

  it('移出别的宿主不会误清自己的排队', () => {
    requestPeek('a');
    releasePeek('b');
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    expect(peekActiveId()).toBe('a');
  });
});

describe('悬停速览：同一时刻只留一张', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    resetPeekState();
  });
  afterEach(() => {
    vi.useRealTimers();
    resetPeekState();
  });

  it('第二张排队时立刻收起已打开的第一张', () => {
    requestPeek('a');
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    requestPeek('b');
    // 不等 b 的延迟，a 必须马上消失，否则两张叠压出重影
    expect(peekActiveId()).toBeNull();
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    expect(peekActiveId()).toBe('b');
  });

  it('连续划过多个帧号只留下最后一张', () => {
    for (const id of ['a', 'b', 'c', 'd']) requestPeek(id);
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    expect(peekActiveId()).toBe('d');
  });

  it('排队中的宿主移出后不会顶掉当前已打开的卡', () => {
    requestPeek('a');
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    requestPeek('b');
    releasePeek('b');
    vi.advanceTimersByTime(PEEK_DELAY_MS * 2);
    expect(peekActiveId()).toBeNull();
    // a 在 b 排队时已被收起，不会自行复活
    releasePeek('a');
    expect(peekActiveId()).toBeNull();
  });

  it('活跃卡变化会通知订阅者，且取消订阅后不再收到', () => {
    const hits: Array<string | null> = [];
    const stop = subscribePeek(() => hits.push(peekActiveId()));
    requestPeek('a');
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    releasePeek('a');
    stop();
    requestPeek('b');
    vi.advanceTimersByTime(PEEK_DELAY_MS);
    expect(hits).toEqual(['a', null]);
  });
});
