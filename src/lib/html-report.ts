// ============ 自包含单文件诊断报告（HTML）============
// 定位：工程师要把结论发给同事或客户，CSV 只能看表、ZIP 只能看切片。
// 这份报告把「结论 + 可信度 + 依据帧 + 误报风险 + 事件时间线 + AP 压力 + 方法论局限」串成一份
// 可直接用邮件转发、浏览器打开、也能直接打印的单文件（CSS 内联、无外部依赖、不联网）。
// 安全：SSID / 域名 / Service 等字段来自抓包，属不可信输入，一律经 esc() 转义后再进 HTML。
import type { AnalysisSummary, AnomalyPoint, ApUtilization, StreamEvent, FrameStatus } from '@/types/pcap';
import { FRAME_STATUS_META, STATUS_LAYER_META, statusLayer } from '@/types/pcap';
import { basisOf, riskOf } from './protocol-basis';

export interface ReportInput {
  summary: AnalysisSummary;
  /** 已按当前筛选范围收敛的异常点（导出按钮所在视图的可见集合） */
  anomalies: AnomalyPoint[];
  utilization: ApUtilization[];
  events?: StreamEvent[];
  /** 解密覆盖：用于在报告里说明「哪些流量看不到」 */
  decrypted?: { decrypted: number; encrypted: number };
  generatedAt?: number;
}

const SEV_LABEL = { critical: '严重', warning: '警告', info: '提示' } as const;
const CONF_LABEL = { high: '高', medium: '中·需旁证', low: '低·待复核' } as const;
const CONF_CLS = { high: 'conf-h', medium: 'conf-m', low: 'conf-l' } as const;

/** 明细最多列这么多条：报告是给人读的，全量清单留在 CSV 里 */
const MAX_DETAIL = 40;
const MAX_EVENTS = 20;
const MAX_APS = 16;

function esc(v: unknown): string {
  return String(v ?? '').replace(/[&<>"']/g, (c) =>
    c === '&' ? '&amp;' : c === '<' ? '&lt;' : c === '>' ? '&gt;' : c === '"' ? '&quot;' : '&#39;',
  );
}

function fmtClock(tsMs: number): string {
  if (!tsMs) return '—';
  const d = new Date(tsMs);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fmtDur(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${(ms / 60_000).toFixed(1)} min`;
}

const pct = (v: number | undefined) => (v === undefined || !Number.isFinite(v) ? '—' : `${v.toFixed(1)}%`);

/** 会话级一句话结论：先给结论，再给依据，避免接收方自己猜 */
function headline(input: ReportInput): string {
  const { anomalies, summary } = input;
  const crit = anomalies.filter((a) => a.severity === 'critical').length;
  const high = anomalies.filter((a) => a.confidence === 'high').length;
  const span = summary.captureEnd - summary.captureStart;
  const base = `本次抓包共 ${summary.totalFrames} 帧、${summary.flows.length} 条 STA↔AP 流，时间跨度 ${fmtDur(span)}，检出 ${anomalies.length} 个异常点`;
  if (!anomalies.length) return `${base}；未发现需要处置的异常。若现场确实有症状，请确认抓包点同时覆盖上下行。`;
  const top = [...anomalies].sort((a, b) => rank(b) - rank(a))[0];
  const layer = STATUS_LAYER_META[statusLayer(top.type)];
  return `${base}（严重 ${crit} 个，其中 ${high} 个有量化证据直接支撑）。首要问题集中在「${layer.label}」层：${top.title} —— ${top.conclusion}`;
}

/** 排序权重：严重度优先，其次可信度，最后时间（越早越靠前） */
function rank(a: AnomalyPoint): number {
  const sev = a.severity === 'critical' ? 300 : a.severity === 'warning' ? 200 : 100;
  const conf = a.confidence === 'high' ? 30 : a.confidence === 'medium' ? 20 : 10;
  return sev + conf;
}

function metricCards(input: ReportInput): string {
  const { anomalies, summary, decrypted } = input;
  const c = { critical: 0, warning: 0, info: 0 };
  for (const a of anomalies) c[a.severity]++;
  const high = anomalies.filter((a) => a.confidence === 'high').length;
  const cards: Array<[string, string, string?]> = [
    ['抓取帧数', String(summary.totalFrames)],
    ['STA↔AP 流', String(summary.flows.length)],
    ['异常点', String(anomalies.length)],
    ['严重 / 警告 / 提示', `${c.critical} / ${c.warning} / ${c.info}`],
    ['有量化证据的结论', `${high} 条`],
    ['加密帧解密覆盖', decrypted ? `${decrypted.decrypted} / ${decrypted.encrypted}` : '—'],
  ];
  return cards
    .map(([k, v, tone]) => `<div class="card"><p class="ck">${esc(k)}</p><p class="cv ${tone ?? ''}">${esc(v)}</p></div>`)
    .join('');
}

function detailTable(input: ReportInput): string {
  const flowById = new Map(input.summary.flows.map((f) => [f.id, f]));
  const list = [...input.anomalies].sort((a, b) => rank(b) - rank(a)).slice(0, MAX_DETAIL);
  if (!list.length) return '<p class="empty">当前筛选范围内没有异常点。</p>';
  const rows = list
    .map((a) => {
      const flow = flowById.get(a.flowId);
      const meta = FRAME_STATUS_META[a.type as FrameStatus];
      const layer = STATUS_LAYER_META[statusLayer(a.type)];
      const frames = (a.evidenceFrames?.length ? a.evidenceFrames : [a.frameIndex]).map((i) => `#${i}`).join(' ');
      const conf = a.confidence ?? 'low';
      return `<tr>
  <td class="mono">${esc(a.id)}</td>
  <td><span class="sev s-${esc(a.severity)}">${esc(SEV_LABEL[a.severity])}</span></td>
  <td><span class="glyph">${esc(layer.glyph)}</span> ${esc(layer.label)}</td>
  <td>${esc(meta?.label ?? String(a.type))}</td>
  <td><span class="conf ${CONF_CLS[conf]}">${esc(CONF_LABEL[conf])}</span></td>
  <td class="mono">${esc(fmtClock(a.tsMs))}</td>
  <td class="mono">${esc(flow ? `${flow.staMac} → ${flow.apMac}` : '全局')}</td>
  <td class="mono">${esc(frames)}</td>
  <td class="long">
    <strong>${esc(a.title)}</strong>
    <div class="why">${esc(a.conclusion)}</div>
    <div class="ev"><b>证据：</b>${esc(a.evidence)}</div>
    ${a.riskNote ? `<div class="risk"><b>误报风险：</b>${esc(a.riskNote)}</div>` : ''}
  </td>
</tr>`;
    })
    .join('');
  const more = input.anomalies.length > list.length
    ? `<p class="note">报告仅列出优先级最高的 ${list.length} 条；其余 ${input.anomalies.length - list.length} 条见同批导出的诊断报告 CSV。</p>`
    : '';
  return `<table class="grid">
<thead><tr>
  <th>编号</th><th>严重度</th><th>协议层</th><th>异常类型</th><th>可信度</th>
  <th>时间</th><th>STA → AP</th><th>依据帧</th><th>结论 / 证据 / 误报风险</th>
</tr></thead>
<tbody>${rows}</tbody>
</table>${more}`;
}

function eventTable(events: StreamEvent[]): string {
  const list = [...events].sort((a, b) => rank({ severity: b.severity } as AnomalyPoint) - rank({ severity: a.severity } as AnomalyPoint)).slice(0, MAX_EVENTS);
  if (!list.length) return '<p class="empty">未聚合出事件（异常点不足以构成有生命周期的故障段）。</p>';
  const rows = list
    .map(
      (e) => `<tr>
  <td class="mono">${esc(fmtClock(e.startMs))}</td>
  <td>${esc(FRAME_STATUS_META[e.type as FrameStatus]?.label ?? String(e.type))}</td>
  <td><span class="sev s-${esc(e.severity)}">${esc(SEV_LABEL[e.severity])}</span></td>
  <td class="mono">${esc(fmtDur(e.durationMs))}</td>
  <td class="mono">${esc(e.apMac ?? '—')}</td>
  <td>${esc(e.summary)}</td>
</tr>`,
    )
    .join('');
  return `<table class="grid"><thead><tr><th>开始</th><th>类型</th><th>严重度</th><th>持续</th><th>AP</th><th>摘要</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function apTable(aps: ApUtilization[]): string {
  const list = [...aps].sort((a, b) => b.airtimeUtilPct - a.airtimeUtilPct).slice(0, MAX_APS);
  if (!list.length) return '<p class="empty">没有可统计的 AP（可能只有管理帧，或全部帧无法归属到 BSS）。</p>';
  const rows = list
    .map(
      (a) => `<tr>
  <td class="mono">${esc(a.apMac)}</td>
  <td>${esc(a.ssid ?? '—')}</td>
  <td class="mono">${esc(a.channel ?? '—')} · ${esc(a.band ?? '—')}</td>
  <td class="mono">${esc(pct(a.airtimeUtilPct))}${a.windowReliable === false ? ' <span class="warn">短窗口</span>' : ''}</td>
  <td class="mono">${esc(pct(a.retryPct))}</td>
  <td class="mono">${esc(pct(a.interferencePct))}</td>
  <td>${esc(a.grade)}</td>
</tr>`,
    )
    .join('');
  return `<table class="grid"><thead><tr><th>AP(BSSID)</th><th>SSID</th><th>信道</th><th>空口利用率</th><th>重传率</th><th>邻区占用</th><th>评级</th></tr></thead><tbody>${rows}</tbody></table>
<p class="note">利用率按「统计窗口内该 AP 全部帧的空口时间 / 窗口长度」估算，窗口不足 1 秒时按 1 秒兜底并标注「短窗口」。跨信道跳变抓包已按信道分段，取压力最大的分段列入上表。</p>`;
}

/** 附录：本次报告里出现的异常类型 → 协议依据 + 判定口径 + 误报风险（只列出现过的，避免灌水） */
function basisAppendix(anomalies: AnomalyPoint[]): string {
  const types = [...new Set(anomalies.map((a) => a.type))] as FrameStatus[];
  if (!types.length) return '<p class="empty">无异常类型需要追溯依据。</p>';
  return types
    .map((t) => {
      const b = basisOf(t);
      const meta = FRAME_STATUS_META[t];
      const layer = STATUS_LAYER_META[statusLayer(t)];
      return `<div class="basis">
  <p class="bt">${esc(layer.glyph)} ${esc(meta?.label ?? String(t))} <span class="glyph">${esc(layer.label)}</span></p>
  ${b ? `<p class="spec mono">${esc(b.spec)}</p>
  <p><b>机制：</b>${esc(b.mechanism)}</p>
  <p><b>判定口径：</b>${esc(b.criterion)}</p>` : '<p class="note">该类型未登记协议依据。</p>'}
  <p><b>误报风险：</b>${esc(riskOf(t) ?? '未登记')}</p>
</div>`;
    })
    .join('');
}

const CSS = `
:root{--fg:#1c2430;--muted:#5f6b7a;--line:#dfe4ea;--bg:#fbfcfd;--card:#f3f6f9;--accent:#0f6fbf}
*{box-sizing:border-box}
body{margin:0;padding:32px 28px 56px;background:var(--bg);color:var(--fg);
 font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
main{max-width:1180px;margin:0 auto}
h1{font-size:22px;margin:0 0 4px;letter-spacing:.5px}
h2{font-size:15px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line)}
h1 span{color:var(--accent)}
.sub{color:var(--muted);font-size:12.5px;margin:0}
.headline{margin:18px 0 0;padding:14px 16px;background:#eef5fb;border-left:4px solid var(--accent);border-radius:0 4px 4px 0;font-size:14px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}
.card{flex:1 1 150px;min-width:140px;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:10px 12px}
.ck{margin:0;color:var(--muted);font-size:11.5px}
.cv{margin:2px 0 0;font-size:17px;font-weight:600;font-variant-numeric:tabular-nums}
.meta{display:flex;flex-wrap:wrap;gap:6px 22px;margin-top:14px;color:var(--muted);font-size:12px}
table.grid{width:100%;border-collapse:collapse;font-size:12px;background:#fff}
table.grid th{text-align:left;font-weight:600;color:var(--muted);background:var(--card);border:1px solid var(--line);padding:6px 8px;white-space:nowrap}
table.grid td{border:1px solid var(--line);padding:6px 8px;vertical-align:top}
table.grid tr:nth-child(even) td{background:#fcfdfe}
td.long{min-width:320px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}
.sev{display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:600;white-space:nowrap}
.s-critical{background:#fdecec;color:#b3261e;border:1px solid #f5c2c0}
.s-warning{background:#fdf5e3;color:#8a5a00;border:1px solid #f0dcae}
.s-info{background:#eaf3fb;color:#14568c;border:1px solid #c9dff2}
.conf{display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;white-space:nowrap}
.conf-h{background:#e7f6ec;color:#146c2e;border:1px solid #b9e0c5}
.conf-m{background:#f2f4f7;color:#3f4a57;border:1px solid #d6dbe2}
.conf-l{background:#fff4e6;color:#8a4b00;border:1px solid #f2d3ae}
.glyph{color:var(--accent);font-weight:700}
.why{margin-top:3px;color:#2a3441}
.ev,.risk{margin-top:3px;color:var(--muted);font-size:11.5px}
.risk{color:#8a4b00}
.note,.empty{color:var(--muted);font-size:12px;margin:8px 0 0}
.warn{background:#fdf5e3;color:#8a5a00;padding:0 4px;border-radius:3px;font-size:10.5px}
.basis{border:1px solid var(--line);border-radius:6px;padding:10px 12px;margin-bottom:10px;background:#fff;font-size:12px}
.basis p{margin:3px 0}
.bt{margin:0 0 6px;font-weight:600;font-size:13px}
.spec{color:var(--accent)}
footer{margin-top:40px;padding-top:12px;border-top:1px solid var(--line);color:var(--muted);font-size:11.5px}
@media print{body{background:#fff;padding:0}.card,table.grid tr:nth-child(even) td{background:#fff}h2{page-break-after:avoid}tr{page-break-inside:avoid}}
`;

/** 生成自包含 HTML 报告（单文件、可邮件转发、可直接打印） */
export function buildHtmlReport(input: ReportInput): Blob {
  const { summary, anomalies, utilization, events = [], decrypted } = input;
  const span = summary.captureEnd - summary.captureStart;
  const generatedAt = input.generatedAt ?? Date.now();
  const html = `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PACKETSCOPE 诊断报告 · ${esc(summary.fileName)}</title>
<style>${CSS}</style>
</head><body><main>
<h1>PACKET<span>SCOPE</span> 诊断报告</h1>
<p class="sub">${esc(summary.fileName)} · 本地解析，数据不出本机</p>

<p class="headline">${esc(headline(input))}</p>

<div class="cards">${metricCards(input)}</div>

<div class="meta">
  <span>抓包时间：${esc(fmtClock(summary.captureStart))} – ${esc(fmtClock(summary.captureEnd))}（${esc(fmtDur(span))}）</span>
  <span>链路类型：${esc(summary.linktype)}</span>
  <span>解析帧：${esc(summary.parsedFrames)} / ${esc(summary.totalFrames)}</span>
  <span>报告生成：${esc(fmtClock(generatedAt))}</span>
</div>

<h2>一、诊断结论（按严重度与可信度排序）</h2>
${detailTable(input)}

<h2>二、事件时间线</h2>
${eventTable(events)}

<h2>三、AP 资源利用率</h2>
${apTable(utilization)}

<h2>四、结论依据与误报风险（附录）</h2>
${basisAppendix(anomalies)}

<h2>五、口径与局限</h2>
<div class="basis">
<p><b>统计范围：</b>只统计本机网卡实际抓到的帧。抓包点之外的干扰、未被捕获的邻区、以及单向抓包缺失的反向流量都不在结论范围内。</p>
<p><b>层级可见性：</b>加密流量在未提供密钥或未成功解密时，应用层（HTTP/DNS/TLS 等）结论不可用；此时报告只覆盖空口层、管理帧层与可推断的传输层结论。</p>
<p><b>利用率口径：</b>空口时间为「帧长 × 速率 + 前导码 + 确认开销」的估算值，窗口不足 1 秒按 1 秒兜底；跨信道跳变抓包已按信道分段，不对同一 AP 做合并平均。</p>
<p><b>可信度定义：</b>高 = 有流级/AP 级量化证据直接支撑；中 = 单帧字段命中且同流窗口内有旁证帧；低 = 仅单帧字段命中，需人工复核后再作为结论引用。</p>
<p><b>处置建议：</b>优先处理「严重 + 高可信」的结论；「待复核」条目应先核对抓包点位置与业务时间点，避免把正常重试、运维踢出、数据质量问题当成故障。</p>
</div>

<footer>由 PACKETSCOPE 生成 · 报告内所有结论均可在同批导出的 CSV / 事件切片 / 上下文 pcap 中逐帧核对</footer>
</main></body></html>`;
  return new Blob([html], { type: 'text/html;charset=utf-8' });
}
