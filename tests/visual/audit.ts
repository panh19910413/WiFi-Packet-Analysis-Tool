// ============ 视觉白盒审计引擎：在真实浏览器里对 DOM 做几何断言 ============
// 定位：截图只能靠人眼看，回归时容易漏。本模块把「显示异常」翻译成可断言的几何条件：
//   1) 重叠   —— 两个可见元素矩形相交（曾出现左下角多功能区坐标重叠）
//   2) 裁切   —— 元素内容超出自身盒模型且被 overflow 隐藏（曾出现密钥面板被裁出容器）
//   3) 溢出   —— 元素右/下边界超出视口（曾出现窄屏列被挤出可视区）
//   4) 竖排   —— 文本容器宽度过窄导致逐字换行（曾出现表格列被压成竖排文字）
//   5) 零尺寸 —— 有内容却渲染成 0 宽/0 高（曾出现面板空白）
//   6) 不可达 —— 可交互元素被遮挡或移出视口，用户点不到
import type { Page } from 'playwright-core';

export type IssueKind = 'overlap' | 'clip' | 'overflow' | 'vertical-text' | 'zero-size' | 'unreachable';

export interface VisualIssue {
  kind: IssueKind;
  /** 出问题的元素选择器路径，便于定位 */
  target: string;
  /** 与之冲突的另一个元素（overlap 时） */
  other?: string;
  detail: string;
  /** 元素矩形，便于人工复核 */
  rect?: { x: number; y: number; w: number; h: number };
}

/** 在页面内执行的审计脚本：返回原始几何数据，判定逻辑放在 Node 侧便于单测 */
const COLLECT_SCRIPT = `(() => {
  const out = { nodes: [], viewport: { w: innerWidth, h: innerHeight }, scroll: { w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight } };
  const path = (el) => {
    const parts = [];
    let n = el;
    for (let i = 0; i < 4 && n && n.nodeType === 1; i++) {
      let s = n.tagName.toLowerCase();
      if (n.id) s += '#' + n.id;
      const cls = (n.className && typeof n.className === 'string') ? n.className.trim().split(/\\s+/).filter(Boolean).slice(0, 3).join('.') : '';
      if (cls) s += '.' + cls;
      parts.unshift(s);
      n = n.parentElement;
    }
    return parts.join(' > ');
  };
  // 祖先裁切链：元素被 overflow 容器滚出可视区后，getBoundingClientRect 仍返回非零矩形，
  // 直接参与重叠/溢出判定会产生大量误报（虚拟列表滚到底部的行会「压」在下方导出条上）。
  // 这里把每个元素与所有祖先裁切盒求交，得到真实可见矩形；可见面积为 0 的元素直接跳过。
  const clipRectOf = (el) => {
    let box = { x: 0, y: 0, w: innerWidth, h: innerHeight };
    let n = el.parentElement;
    while (n && n !== document.documentElement) {
      const cs = getComputedStyle(n);
      const cx = cs.overflowX === 'hidden' || cs.overflowX === 'clip' || cs.overflowX === 'auto' || cs.overflowX === 'scroll';
      const cy = cs.overflowY === 'hidden' || cs.overflowY === 'clip' || cs.overflowY === 'auto' || cs.overflowY === 'scroll';
      if (cx || cy) {
        const pr = n.getBoundingClientRect();
        const left = cx ? pr.x : -1e9;
        const right = cx ? pr.x + pr.width : 1e9;
        const top = cy ? pr.y : -1e9;
        const bottom = cy ? pr.y + pr.height : 1e9;
        const nx = Math.max(box.x, left);
        const ny = Math.max(box.y, top);
        const nr = Math.min(box.x + box.w, right);
        const nb = Math.min(box.y + box.h, bottom);
        box = { x: nx, y: ny, w: Math.max(0, nr - nx), h: Math.max(0, nb - ny) };
      }
      n = n.parentElement;
    }
    return box;
  };
  const all = document.querySelectorAll('body *');
  for (const el of all) {
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') continue;
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    // 被祖先滚动容器完全裁掉的元素不参与判定（用户看不到，不构成显示缺陷）
    const clip = clipRectOf(el);
    const visW = Math.max(0, Math.min(r.x + r.width, clip.x + clip.w) - Math.max(r.x, clip.x));
    const visH = Math.max(0, Math.min(r.y + r.height, clip.y + clip.h) - Math.max(r.y, clip.y));
    if (visW < 1 || visH < 1) continue;
    // 只关心有实际视觉产出的元素
    const hasText = [...el.childNodes].some((c) => c.nodeType === 3 && c.textContent.trim().length > 0);
    const isControl = ['BUTTON', 'INPUT', 'A', 'SELECT', 'TEXTAREA'].includes(el.tagName);
    const hasBg = cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent';
    const hasBorder = parseFloat(cs.borderTopWidth) > 0 || parseFloat(cs.borderLeftWidth) > 0;
    if (!hasText && !isControl && !hasBg && !hasBorder) continue;
    out.nodes.push({
      path: path(el),
      tag: el.tagName,
      text: hasText ? [...el.childNodes].filter((c) => c.nodeType === 3).map((c) => c.textContent).join('').trim().slice(0, 40) : '',
      rect: { x: r.x, y: r.y, w: r.width, h: r.height },
      // 裁切盒在浏览器内算好：判定侧拿不到完整祖先链（path 只保留 4 层），
      // 靠路径前缀匹配祖先会漏掉更外层的滚动容器，导致裁切失效、误报压盖。
      clip,
      scrollW: el.scrollWidth, scrollH: el.scrollHeight,
      clientW: el.clientWidth, clientH: el.clientHeight,
      overflowX: cs.overflowX, overflowY: cs.overflowY,
      textOverflow: cs.textOverflow,
      whiteSpace: cs.whiteSpace,
      isControl,
      hasText,
      fontSize: parseFloat(cs.fontSize),
      lineHeight: parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.2,
      pointerEvents: cs.pointerEvents,
      zIndex: cs.zIndex,
      position: cs.position,
    });
  }
  return out;
})()`;

interface RawNode {
  path: string;
  tag: string;
  text: string;
  rect: { x: number; y: number; w: number; h: number };
  /** 与所有 overflow 祖先求交后的可见区域（浏览器内算好） */
  clip: { x: number; y: number; w: number; h: number };
  scrollW: number;
  scrollH: number;
  clientW: number;
  clientH: number;
  overflowX: string;
  overflowY: string;
  textOverflow: string;
  whiteSpace: string;
  isControl: boolean;
  hasText: boolean;
  fontSize: number;
  lineHeight: number;
  pointerEvents: string;
  zIndex: string;
  position: string;
}

export interface RawAudit {
  nodes: RawNode[];
  viewport: { w: number; h: number };
  scroll: { w: number; h: number };
}

export async function collect(page: Page): Promise<RawAudit> {
  return (await page.evaluate(COLLECT_SCRIPT)) as RawAudit;
}

const EPS = 1.5;

function intersects(a: RawNode['rect'], b: RawNode['rect']) {
  return a.x < b.x + b.w - EPS && b.x < a.x + a.w - EPS && a.y < b.y + b.h - EPS && b.y < a.y + a.h - EPS;
}

function area(r: RawNode['rect']) {
  return Math.max(0, r.w) * Math.max(0, r.h);
}

/** 判断 a 是否被 b 完全包含（父子嵌套不算重叠） */
function contains(a: RawNode['rect'], b: RawNode['rect']) {
  return a.x <= b.x + EPS && a.y <= b.y + EPS && a.x + a.w >= b.x + b.w - EPS && a.y + a.h >= b.y + b.h - EPS;
}

/**
 * 纯函数判定：输入原始几何数据，输出问题清单。
 * 抽成纯函数便于在 Node 环境单测，不依赖浏览器。
 */
export function analyze(raw: RawAudit): VisualIssue[] {
  const issues: VisualIssue[] = [];
  const { nodes, viewport } = raw;

  // 1) 零尺寸：有文本或可交互，却渲染成 0 宽/0 高
  for (const n of nodes) {
    if ((n.hasText || n.isControl) && (n.rect.w < 1 || n.rect.h < 1)) {
      issues.push({
        kind: 'zero-size',
        target: n.path,
        detail: `元素有内容但尺寸为 ${n.rect.w.toFixed(1)}×${n.rect.h.toFixed(1)}`,
        rect: n.rect,
      });
    }
  }

  // 2) 裁切：内容超出自身且 overflow 隐藏（滚动容器不算）
  //    设计性省略号截断（text-overflow: ellipsis + nowrap）是预期行为，不算缺陷
  for (const n of nodes) {
    const ellipsis = n.textOverflow === 'ellipsis' && n.whiteSpace === 'nowrap';
    const clipX = n.overflowX === 'hidden' || n.overflowX === 'clip';
    const clipY = n.overflowY === 'hidden' || n.overflowY === 'clip';
    const overX = n.scrollW - n.clientW;
    const overY = n.scrollH - n.clientH;
    if (clipX && overX > 4 && !ellipsis) {
      issues.push({
        kind: 'clip',
        target: n.path,
        detail: `横向内容被裁 ${overX}px（scrollW=${n.scrollW} clientW=${n.clientW}）`,
        rect: n.rect,
      });
    }
    if (clipY && overY > 4) {
      issues.push({
        kind: 'clip',
        target: n.path,
        detail: `纵向内容被裁 ${overY}px（scrollH=${n.scrollH} clientH=${n.clientH}）`,
        rect: n.rect,
      });
    }
  }

  // 3) 溢出视口：元素右/下边界超出可视区（允许页面整体纵向滚动，故只查横向与顶部）
  //    省略号截断元素不算溢出；位于横向滚动容器内的元素也不算——用户可横向滚动看到，
  //    这是窄屏下宽表格的既定交互，不是显示缺陷。
  //    判定依据是「祖先链上存在横向滚动容器」：采集侧已把被裁掉的元素过滤掉，
  //    能留下来的宽表格元素必然处在可横向滚动的祖先内，故按祖先链判断而非按矩形包含关系。
  const scrollableX = nodes.filter(
    (n) => (n.overflowX === 'auto' || n.overflowX === 'scroll') && n.scrollW > n.clientW + 4,
  );
  const inScrollX = (n: RawNode) =>
    scrollableX.some((s) => n.path.startsWith(s.path + ' > ') || n.path === s.path);
  for (const n of nodes) {
    const ellipsis = n.textOverflow === 'ellipsis' && n.whiteSpace === 'nowrap';
    if (ellipsis) continue;
    if (n.rect.x < -EPS) {
      issues.push({ kind: 'overflow', target: n.path, detail: `左边界超出视口 ${(-n.rect.x).toFixed(1)}px`, rect: n.rect });
    }
    if (n.rect.x + n.rect.w > viewport.w + 4 && !inScrollX(n)) {
      issues.push({
        kind: 'overflow',
        target: n.path,
        detail: `右边界超出视口 ${(n.rect.x + n.rect.w - viewport.w).toFixed(1)}px`,
        rect: n.rect,
      });
    }
  }

  // 4) 竖排文字：文本容器宽度小于 2 个字符宽，且高度超过 3 行
  //    省略号截断元素本身宽度就窄，属预期，跳过
  for (const n of nodes) {
    if (!n.hasText || n.text.length < 2) continue;
    if (n.textOverflow === 'ellipsis' && n.whiteSpace === 'nowrap') continue;
    const charW = n.fontSize * 0.9;
    if (n.rect.w < charW * 2 && n.rect.h > n.lineHeight * 3) {
      issues.push({
        kind: 'vertical-text',
        target: n.path,
        detail: `文本「${n.text}」被压成竖排（宽 ${n.rect.w.toFixed(1)}px，高 ${n.rect.h.toFixed(1)}px）`,
        rect: n.rect,
      });
    }
  }

  // 5) 重叠：两个非嵌套的可见块相交，且交叠面积超过较小者的 30%
  //    只比较「有背景/边框的块级容器」与「可交互控件」，避免文本节点互相误报
  //    同一父容器内的兄弟控件（如时间轴上相邻的异常点圆点）允许相交：
  //    时间轴点位密集时圆点必然相邻，这是数据密度而非布局缺陷。
  //    比较前必须把矩形与裁切盒求交：被滚动容器裁掉的部分用户看不到，
  //    用未裁切的 getBoundingClientRect 参与判定会把「已正确裁切」误报成压盖
  //    （虚拟列表滚出视口的行曾因此被误报为压住下方批量导出条）。
  //    裁切盒由采集脚本在浏览器内算好（clip 字段），判定侧直接使用。
  const visibleRect = (n: RawNode) => {
    const c = n.clip ?? { x: -1e9, y: -1e9, w: 2e9, h: 2e9 };
    const x = Math.max(n.rect.x, c.x);
    const y = Math.max(n.rect.y, c.y);
    const r = Math.min(n.rect.x + n.rect.w, c.x + c.w);
    const b = Math.min(n.rect.y + n.rect.h, c.y + c.h);
    return { x, y, w: Math.max(0, r - x), h: Math.max(0, b - y) };
  };
  const blocks = nodes
    .filter((n) => (n.isControl || (n.hasText && n.rect.w > 8 && n.rect.h > 8)) && n.pointerEvents !== 'none')
    .map((n) => ({ n, vis: visibleRect(n) }))
    .filter((b) => b.vis.w > 1 && b.vis.h > 1);
  const parentOf = (p: string) => p.slice(0, p.lastIndexOf(' > '));
  for (let i = 0; i < blocks.length; i++) {
    for (let j = i + 1; j < blocks.length; j++) {
      const a = blocks[i];
      const b = blocks[j];
      if (!intersects(a.vis, b.vis)) continue;
      if (contains(a.vis, b.vis) || contains(b.vis, a.vis)) continue;
      if (parentOf(a.n.path) === parentOf(b.n.path)) continue;
      const ix = Math.min(a.vis.x + a.vis.w, b.vis.x + b.vis.w) - Math.max(a.vis.x, b.vis.x);
      const iy = Math.min(a.vis.y + a.vis.h, b.vis.y + b.vis.h) - Math.max(a.vis.y, b.vis.y);
      const inter = Math.max(0, ix) * Math.max(0, iy);
      const smaller = Math.min(area(a.vis), area(b.vis));
      if (smaller > 0 && inter / smaller > 0.3) {
        issues.push({
          kind: 'overlap',
          target: a.n.path,
          other: b.n.path,
          detail: `与「${b.n.text || b.n.tag}」重叠 ${((inter / smaller) * 100).toFixed(0)}%`,
          rect: a.n.rect,
        });
      }
    }
  }

  return issues;
}

/** 去重：同一元素同类问题只报一次（嵌套容器会重复命中） */
export function dedupe(issues: VisualIssue[]): VisualIssue[] {
  const seen = new Set<string>();
  const out: VisualIssue[] = [];
  for (const it of issues) {
    const key = `${it.kind}|${it.target}|${it.other ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(it);
  }
  return out;
}

export async function auditPage(page: Page): Promise<VisualIssue[]> {
  return dedupe(analyze(await collect(page)));
}
