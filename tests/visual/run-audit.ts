// ============ 视觉白盒自动化巡检：真实浏览器逐视图跑几何断言 ============
// 用法：pnpm run visual:audit
// 前置：dev 服务已在 3015 端口运行（pnpm run build 会自动拉起）
// 输出：控制台报告 + tmp/visual-audit/report.json，退出码非 0 表示存在显示异常
import { chromium, type Browser, type Page } from 'playwright-core';
import { mkdirSync, writeFileSync } from 'node:fs';
import { auditPage, type VisualIssue } from './audit';

const BASE = process.env.AUDIT_BASE ?? 'http://127.0.0.1:3015';
const OUT_DIR = 'tmp/visual-audit';

/** 巡检矩阵：每个视图 × 每个视口宽度 */
const VIEWS = ['anomaly', 'events', 'sequence', 'utilization', 'decrypted'] as const;
const VIEWPORTS = [
  { name: 'desktop', width: 1920, height: 1080 },
  { name: 'laptop', width: 1440, height: 900 },
  { name: 'narrow', width: 892, height: 900 },
  { name: 'mobile', width: 390, height: 844 },
];

/** 演示场景：覆盖单 AP 多 STA、多 AP、6GHz、解密链路 */
const SCENARIOS = ['', 'beacon-probe', 'wifi6e-6g-deauth', 'eapol-decrypt'];

/**
 * 载入链路场景：与演示场景正交，验证三条非演示入口的 UI 是否也干净。
 * - giant：虚拟 30GB 样本 → 走流式索引链路（分块扫描 + 按需读盘）
 * - remote：远程源面板（服务器地址/路径表单 + 历史记录）
 * - folder：文件夹多 pcap 按时间线拼接（源文件时间线面板）
 */
const LOADERS = ['giant', 'remote', 'folder'] as const;
type Loader = (typeof LOADERS)[number];

interface CaseResult {
  scenario: string;
  view: string;
  viewport: string;
  issues: VisualIssue[];
}

async function waitReady(page: Page) {
  // 等演示数据载入完成：顶栏出现帧数统计或左栏出现流列表
  await page.waitForSelector('[data-flow-list], header', { timeout: 20000 });
  await page.waitForTimeout(1200);
}

/** 流式索引链路：等扫描完成（工作台装配出 AP 总览）后进入工作台 */
async function waitStreamReady(page: Page) {
  await page.waitForSelector('header', { timeout: 20000 });
  // 顶栏「帧数」统计在窄视口被响应式隐藏，改用始终可见的 AP 总览标题判定索引完成
  await page.waitForFunction(() => document.body.innerText.includes('AP 网络总览'), { timeout: 180000 });
  await page.waitForTimeout(1500);
}

/** 远程源面板：等表单渲染完成 */
async function waitRemoteReady(page: Page) {
  await page.waitForSelector('header', { timeout: 20000 });
  await page.waitForTimeout(1200);
}

async function runCase(browser: Browser, scenario: string, view: string, vp: (typeof VIEWPORTS)[number]): Promise<CaseResult> {
  const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  const q = new URLSearchParams();
  if (scenario) q.set('demo', scenario); else q.set('autoDemo', '1');
  q.set('view', view);
  const url = `${BASE}/?${q.toString()}`;
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    await waitReady(page);
    const issues = await auditPage(page);
    return { scenario: scenario || 'autoDemo', view, viewport: vp.name, issues };
  } catch (e) {
    return {
      scenario: scenario || 'autoDemo',
      view,
      viewport: vp.name,
      issues: [{ kind: 'zero-size', target: 'page', detail: `巡检失败：${(e as Error).message}` }],
    };
  } finally {
    await ctx.close();
  }
}

/** 载入链路巡检：URL 参数触发对应入口，再跑几何断言 */
async function runLoaderCase(browser: Browser, loader: Loader, view: string, vp: (typeof VIEWPORTS)[number]): Promise<CaseResult> {
  const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  const q = new URLSearchParams();
  q.set(loader, '1');
  q.set('view', view);
  const url = `${BASE}/?${q.toString()}`;
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    if (loader === 'giant') await waitStreamReady(page);
    else if (loader === 'remote') await waitRemoteReady(page);
    else await waitReady(page);
    const issues = await auditPage(page);
    return { scenario: `loader:${loader}`, view, viewport: vp.name, issues };
  } catch (e) {
    return {
      scenario: `loader:${loader}`,
      view,
      viewport: vp.name,
      issues: [{ kind: 'zero-size', target: 'page', detail: `巡检失败：${(e as Error).message}` }],
    };
  } finally {
    await ctx.close();
  }
}

async function main() {
  mkdirSync(OUT_DIR, { recursive: true });
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH ?? '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  const results: CaseResult[] = [];
  for (const scenario of SCENARIOS) {
    for (const view of VIEWS) {
      for (const vp of VIEWPORTS) {
        const r = await runCase(browser, scenario, view, vp);
        results.push(r);
        const tag = r.issues.length ? `✗ ${r.issues.length}` : '✓';
        console.log(`[${tag}] ${r.scenario} / ${r.view} / ${r.viewport}`);
      }
    }
  }

  // 载入链路：流式索引 / 远程源 / 文件夹拼接，同样跑满 5 视图 × 4 视口
  for (const loader of LOADERS) {
    for (const view of VIEWS) {
      for (const vp of VIEWPORTS) {
        const r = await runLoaderCase(browser, loader, view, vp);
        results.push(r);
        const tag = r.issues.length ? `✗ ${r.issues.length}` : '✓';
        console.log(`[${tag}] ${r.scenario} / ${r.view} / ${r.viewport}`);
      }
    }
  }
  await browser.close();

  const total = results.reduce((n, r) => n + r.issues.length, 0);
  writeFileSync(`${OUT_DIR}/report.json`, JSON.stringify({ generatedAt: new Date().toISOString(), total, results }, null, 2));

  if (total) {
    console.log(`\n发现 ${total} 处显示异常：`);
    for (const r of results) {
      if (!r.issues.length) continue;
      console.log(`\n── ${r.scenario} / ${r.view} / ${r.viewport}`);
      for (const i of r.issues.slice(0, 12)) {
        console.log(`   [${i.kind}] ${i.target}${i.other ? ` ↔ ${i.other}` : ''} — ${i.detail}`);
      }
      if (r.issues.length > 12) console.log(`   …另有 ${r.issues.length - 12} 条`);
    }
  } else {
    console.log('\n全部视图通过视觉白盒审计。');
  }
  process.exit(total ? 1 : 0);
}

main().catch((e) => {
  console.error('巡检异常终止：', e);
  process.exit(2);
});
