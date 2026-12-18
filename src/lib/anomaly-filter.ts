// ============ 异常表过滤表达式：类 Wireshark display filter 的轻量实现 ============
// 语法：field op value，多个条件用 and/or 连接（不支持括号，从左到右求值）
//   field: sev|severity | type | id | flow | layer | frame|frameIndex | time|ts | title|evidence|text
//   op:    = == ~ != !~ > < >= <= （无操作符时按 ~ 处理；time 支持 "12:03:45" 或秒数）
//   value: 裸词 / '单引号' / "双引号"（含空格）
import type { AnomalyPoint } from '@/types/pcap';
import { FRAME_STATUS_META, STATUS_LAYER_META, statusLayer } from '@/types/pcap';

export interface FilterResult { ok: boolean; error?: string; test?: (a: AnomalyPoint) => boolean }

const SEV_ALIAS: Record<string, number> = { info: 0, warning: 1, warn: 1, critical: 2, crit: 2, fatal: 2 };

/** 时间字段归一化为 ms（当日绝对毫秒或相对值均可比较，统一取 getHours 组合） */
function timeOf(tsMs: number): number {
  const d = new Date(tsMs);
  return ((d.getHours() * 60 + d.getMinutes()) * 60 + d.getSeconds()) * 1000 + d.getMilliseconds();
}

function parseTimeVal(raw: string): number | null {
  const v = raw.trim();
  if (/^\d+(\.\d+)?$/.test(v)) return Math.round(parseFloat(v) * 1000); // 纯数字按“秒”
  const m = v.match(/^(\d{1,2}):(\d{1,2})(?::(\d{1,2}))?(?:\.(\d{1,3}))?$/);
  if (!m) return null;
  return ((+m[1] * 60 + +m[2]) * 60 + (m[3] ? +m[3] : 0)) * 1000 + (m[4] ? +m[4].padEnd(3, '0') : 0);
}

function fieldValue(a: AnomalyPoint, field: string): string | number | undefined {
  switch (field) {
    case 'sev': case 'severity': return a.severity;
    // type 同时匹配内部键与中文标签：表格里显示的是「TCP重传」，用户照抄输 type=重传 才符合直觉
    case 'type': return `${a.type} ${FRAME_STATUS_META[a.type]?.label ?? ''}`;
    case 'id': return a.id;
    case 'flow': return a.flowId;
    // 按协议层筛选：layer=空口 能一次捞出整层，比逐个写 type 再 or 起来省事
    case 'layer': return STATUS_LAYER_META[statusLayer(a.type)].label;
    case 'frame': case 'frameindex': return a.frameIndex;
    case 'time': case 'ts': return a.tsMs ? timeOf(a.tsMs) : undefined;
    case 'title': return a.title;
    case 'evidence': return a.evidence;
    case 'text': return `${a.id} ${a.type} ${FRAME_STATUS_META[a.type]?.label ?? ''} ${a.title} ${a.evidence}`.toLowerCase();
    default: return undefined;
  }
}

/** 词法切分：保留引号内空格，并把粘连的比较式拆成 field / op / value 三段 */
function tokenize(src: string): string[] {
  const raw: string[] = [];
  const re = /'[^']*'|"[^"]*"|[^\s'"]+/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) raw.push(m[0]);
  const out: string[] = [];
  for (const t of raw) {
    const unq = t.replace(/^(['"])(.*)\1$/, '$2');
    // 仅在非引号原文上拆分粘连操作符，避免破坏 'a=b' 这类含空格的值
    const mm = /^([A-Za-z][\w.]*)(==|!=|!~|>=|<=|=|>|<|~)(.*)$/.exec(t);
    if (mm) { out.push(mm[1], mm[2], mm[3] === '' ? '__EMPTY__' : mm[3].replace(/^(['"])(.*)\1$/, '$2')); continue; }
    out.push(unq);
  }
  return out;
}

interface Cond { field: string; op: string; val: string; isTime: boolean; isNum: boolean }

function compileCond(tokens: string[], start: number): { cond: Cond; next: number } | { error: string } {
  const lhs = tokens[start];
  if (!lhs) return { error: '表达式不完整' };
  let field = lhs.toLowerCase().replace(/\./g, '');
  let op = '~';
  let i = start + 1;
  const OPS = ['==', '!=', '!~', '>=', '<=', '=', '>', '<', '~'];
  if (i < tokens.length && OPS.includes(tokens[i])) { op = tokens[i]; i++; }
  else if (i < tokens.length && /^(=|~|>|<|!)/.test(tokens[i])) {
    // 粘连写法：type=dns-error
    const t = tokens[i];
    const mm = t.match(/^(==|!=|!~|>=|<=|=|>|<|~)(.*)$/);
    if (mm) { op = mm[1]; tokens.splice(i, 1, mm[2] === '' ? '__EMPTY__' : mm[2]); }
  }
  const val = tokens[i];
  if (val === undefined || val === '__EMPTY__') return { error: `缺少 "${field}" 的比较值` };
  const KNOWN = ['sev', 'severity', 'type', 'id', 'flow', 'layer', 'frame', 'frameindex', 'time', 'ts', 'title', 'evidence', 'text'];
  if (!KNOWN.includes(field)) return { error: `未知字段 "${field}"（支持 sev/type/id/flow/layer/frame/time/title/text）` };
  const isTime = field === 'time' || field === 'ts';
  const isNum = field === 'frame' || field === 'frameindex' || isTime;
  return { cond: { field, op, val, isTime, isNum }, next: i + 1 };
}

export function compileFilter(src: string): FilterResult {
  const trimmed = src.trim();
  if (!trimmed) return { ok: true, test: () => true };
  const tokens = tokenize(trimmed);
  const conds: Cond[] = [];
  const joins: string[] = [];
  let i = 0;
  while (i < tokens.length) {
    const r = compileCond(tokens, i);
    if ('error' in r) return { ok: false, error: r.error };
    conds.push(r.cond);
    i = r.next;
    if (i < tokens.length) {
      const j = tokens[i].toLowerCase();
      if (j !== 'and' && j !== 'or') return { ok: false, error: `无法识别的连接词 "${tokens[i]}"（仅支持 and / or）` };
      joins.push(j);
      i++;
    }
  }
  const match = (c: Cond, a: AnomalyPoint): boolean => {
    const raw = fieldValue(a, c.field);
    if (raw === undefined) return false;
    if (c.isNum) {
      const want = c.isTime ? parseTimeVal(c.val) : Number(c.val);
      if (want === null || Number.isNaN(want)) return false;
      const got = typeof raw === 'number' ? raw : Number(raw);
      switch (c.op) {
        case '=': case '==': case '~': return got === want;
        case '!=': return got !== want;
        case '>': return got > want;
        case '<': return got < want;
        case '>=': return got >= want;
        case '<=': return got <= want;
        default: return false;
      }
    }
    const hay = String(raw).toLowerCase();
    const needle = c.val.toLowerCase();
    switch (c.op) {
      case '~': case '=': case '==': return hay.includes(needle);
      case '!': case '!~': case '!=': return !hay.includes(needle);
      default: return false;
    }
  };
  const test = (a: AnomalyPoint): boolean => {
    let acc = match(conds[0], a);
    for (let k = 1; k < conds.length; k++) acc = joins[k - 1] === 'or' ? acc || match(conds[k], a) : acc && match(conds[k], a);
    return acc;
  };
  return { ok: true, test };
}
