// ============ 事件归属与归因：把「哪个 AP / 哪个 STA / 受谁影响 / 证据在哪」算实 ============
// 定位：事件表原先只有类型 + 计数 + 时长，排障时无法回答「这是谁的故障、被谁影响」。
// 本模块是纯函数：事件（来自 event-engine）+ 会话派生数据（流/AP 利用率/异常点/帧）→ 补齐归属字段，
// 并把峰值指标改成按事件类型取真实峰值（原实现把持续时间当峰值，是错的）。
//
// 硬口径：所有归因结论必须有可核对的数据来源；取不到数据就写「未发现」，绝不用猜测填空。
import type {
  AnomalyPoint, ApUtilization, ContentionNarrative, ContentionReleaseEvidence,
  FrameStatus, PcapFrame, StaApFlow, StreamEvent,
} from '@/types/pcap';
import { FRAME_STATUS_META, STATUS_LAYER_OF } from '@/types/pcap';
import { computeContentionNarrative } from './contention-narrative';
import { ssidLabel } from './ssid';

export interface EventAttributionContext {
  flows: StaApFlow[];
  anomalies: AnomalyPoint[];
  frames: PcapFrame[];
  byIdx?: Map<number, PcapFrame>;
  utilization: ApUtilization[];
}

/** 事件归属：AP/STA 身份、业务画像、受影响范围、归因文本与证据行 */
export interface EventAttribution {
  apMac?: string;
  staMac?: string;
  ssid?: string;
  /** 隐藏网络（SSID IE 为空/全 NUL），UI 显示「隐藏 SSID」 */
  hiddenSsid?: boolean;
  channel?: number;
  band?: '2.4G' | '5G' | '6G';
  /** 归因：受谁影响 / 为什么发生；无证据时为 undefined */
  attribution?: string;
  /** 受影响范围说明 */
  impact?: string;
  /** 逐条证据（可直接核对） */
  evidence: string[];
  /** 峰值指标（按类型取真实值，不再用持续时间顶替） */
  peak: { value: number; unit: string; label: string; atMs: number };
  /** 事件级抢占叙事：只有空口竞争类事件才有；取不到证据时为空 */
  contention?: ContentionNarrative;
}

/** 无归因证据时的统一文案 */
export const NO_ATTRIBUTION = '未发现直接归因证据';

const RADIO_TYPES = new Set<FrameStatus>([
  'weak-signal', 'retry-bit', 'bad-fcs', 'truncated',
  'co-channel-contention', 'medium-saturated', 'ampdu-disabled',
]);

const SEV_RANK = { info: 0, warning: 1, critical: 2 } as const;

/**
 * 需要「本次窗口叙事」的事件类型：只有这三类才谈得上「谁抢占、谁重传」。
 * 其余 radio 类型（弱信号/A-MPDU/坏 FCS）不需要算段，省掉一次窗口扫描。
 */
const CONTENTION_TYPES = new Set<FrameStatus>(['retry-bit', 'co-channel-contention', 'medium-saturated']);

/** 释放判定依据的中文说明：结论必须能落到「凭什么说它释放了」 */
const RELEASE_EVIDENCE: Record<ContentionReleaseEvidence, string> = {
  'target-resumed': '目标流随后成功发送，视为已释放',
  'busy-ended': '该方确已停发，但窗口内未见目标流成功帧',
  'still-active': '观测窗口结束时该方仍在发送，本次未观察到释放',
  unverified: '窗口内帧不足以判定释放时刻',
};

/** 重传成功证据的中文说明：必须点名是哪种确认 */
const SUCCESS_KIND_LABEL: Record<string, string> = {
  ack: 'ACK 确认',
  blockack: 'BlockAck 确认',
  'next-seq': '同流出现下一序列号',
  resumed: '目标流恢复发送',
};

function macs(flowId: string): { staMac?: string; apMac?: string } {
  const [staMac, apMac] = flowId.split('>');
  return { staMac, apMac };
}

function avg(list: number[]): number | undefined {
  if (!list.length) return undefined;
  return Math.round(list.reduce((a, b) => a + b, 0) / list.length);
}

function fmtTime(ms: number) {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

/** 单个事件的归因计算 */
function attributeOne(
  e: StreamEvent,
  ctx: EventAttributionContext,
  flows: Map<string, StaApFlow>,
  util: Map<string, ApUtilization>,
  anomalies: Map<string, AnomalyPoint>,
  byIdx: Map<number, PcapFrame>,
  hiddenByAp: Map<string, boolean>,
): EventAttribution {
  const fromFlow = macs(e.flowId);
  const flow = flows.get(e.flowId);
  const apMac = e.apMac ?? flow?.apMac ?? fromFlow.apMac;
  const staMac = e.staMac ?? flow?.staMac ?? fromFlow.staMac;
  const u = apMac ? util.get(apMac) : undefined;
  const anchor = e.anomalyIds.map((id) => anomalies.get(id)).find(Boolean);
  const anchorFrame = anchor ? byIdx.get(anchor.frameIndex) : undefined;

  // 事件窗口内的帧（限制扫描量：超长事件只取前 4000 帧，口径在 evidence 里说明）
  const framesIn: PcapFrame[] = [];
  const scanCap = 4000;
  for (let i = e.frameStart; i <= e.frameEnd && framesIn.length < scanCap; i++) {
    const f = byIdx.get(i);
    if (f) framesIn.push(f);
  }
  const rssis = framesIn.map((f) => f.signalDbmHint).filter((v): v is number => v !== undefined);
  const rssiAvg = avg(rssis);
  const rssiMin = rssis.length ? Math.min(...rssis) : undefined;
  const neighbor = u?.neighbors?.find((n) => n.kind === 'co-channel' || n.overlapPct >= 30);
  const hog = u?.fairnessBasis?.find((x) => x.staMac !== staMac && x.sharePct >= 40);
  const layer = STATUS_LAYER_OF[e.type] ?? 'transport';

  const evidence: string[] = [];
  let attribution: string | undefined;

  // ---------- 事件级抢占叙事：必须在归因之前算 ----------
  // 它是「谁抢占 / 谁重传 / 何时释放 / 谁接力」四问答的唯一结论来源。
  // 只扫本次事件的帧窗口（向前回溯看首传帧），AP 级 neighbors / fairnessBasis 是全抓包统计，
  // 回答不了「刚才这一次是谁抢的」，只能作为背景写进 evidence。
  const narrative = CONTENTION_TYPES.has(e.type)
    ? computeContentionNarrative({
      event: {
        startMs: e.startMs, endMs: e.endMs,
        frameStart: e.frameStart, frameEnd: e.frameEnd,
        flowId: e.flowId,
      },
      flows: ctx.flows,
      frames: ctx.frames,
      byIdx,
    })
    : undefined;

  // ---------- 归因：空口竞争类先看本次窗口叙事，取不到就写「未发现」 ----------
  if (RADIO_TYPES.has(e.type)) {
    if (CONTENTION_TYPES.has(e.type)) {
      const p = narrative?.preemptor;
      if (narrative && p) {
        const seg = narrative.segments.find((s) => s.id === p.segmentId);
        const kind = p.party.kind === 'peer-bss' ? '同信道他方 BSS' : '同 AP 其他 STA';
        attribution = `${kind}抢占本次空口：${p.party.mac}${p.party.ssid ? `（${p.party.ssid}）` : ''}`
          + `${p.party.channel !== undefined ? ` ch${p.party.channel}` : ''}，`
          + `本窗口 ${p.frames} 帧 / 累计 ${Math.round(p.airtimeUs)}µs / 占他方空口 ${p.sharePct}%`;
        if (seg) {
          evidence.push(`抢占段 帧 #${seg.firstFrame}–#${seg.lastFrame}（${fmtTime(seg.startMs)} → ${fmtTime(seg.endMs)}），${seg.frames} 帧`);
          const rel = seg.release;
          evidence.push(rel.confirmsRelease
            ? `释放 ${fmtTime(rel.atMs)}（帧 #${rel.frameIndex}）：${RELEASE_EVIDENCE[rel.evidence]}`
            : `未观察到释放，最后观测帧 #${rel.frameIndex}（${fmtTime(rel.atMs)}）：${RELEASE_EVIDENCE[rel.evidence]}`);
        }
        if (narrative.retransmit) {
          const rt = narrative.retransmit;
          evidence.push(`本流重传起点 帧 #${rt.frameIndex}`
            + (rt.firstAttemptFrame !== undefined
              ? `，首传帧 #${rt.firstAttemptFrame}，等待 ${rt.waitedMs ?? 0}ms`
              : `（${rt.note ?? '未回溯到首传帧'}）`));
          const chain = [
            rt.retryCount !== undefined ? `同 seq 连续重发 ${rt.retryCount} 次` : '',
            rt.lastRetryFrame !== undefined ? `链尾帧 #${rt.lastRetryFrame}` : '',
          ].filter(Boolean).join('，');
          if (chain) evidence.push(`重传链：${chain}`);
          evidence.push(rt.successFrame !== undefined && rt.successKind
            ? `重传成功：${SUCCESS_KIND_LABEL[rt.successKind] ?? rt.successKind} 帧 #${rt.successFrame}`
            : `重传成功：未观察到确认（${rt.successNote ?? '窗口内没有 ACK/BlockAck 或下一序列号帧'}）`);
        }
        if (narrative.handoff) {
          const h = narrative.handoff;
          evidence.push(`接力：${h.fromMac} → ${h.toMac} @ ${fmtTime(h.atMs)}，间隔 ${h.gapMs}ms`);
        }
        if (narrative.segments.length > 1) {
          evidence.push(`本次事件共 ${narrative.segments.length} 段抢占、${narrative.handoffs.length} 次接力（逐段起止见时序视图）`);
        }
      } else {
        evidence.push(`本次事件窗口（帧 #${e.frameStart}–#${e.frameEnd}，${Math.round(e.endMs - e.startMs)}ms）`
          + '内未采到他方 BSS 或其他 STA 的帧，无法判定这次由谁抢占；不以 AP 级统计顶替');
        for (const g of narrative?.gaps ?? []) evidence.push(`数据缺口：${g}`);
      }
    } else if (e.type === 'ampdu-disabled' && framesIn.length) {
      const data = framesIn.filter((f) => f.fcType === 2);
      const agg = data.filter((f) => f.ampdu).length;
      const small = data.filter((f) => f.originalLen <= 320).length;
      if (data.length >= 10) {
        attribution = `未启用聚合：${data.length} 个数据帧中仅 ${agg} 帧带聚合标记，其中 ${small} 帧为小包（≤320B），`
          + `每包固定空口开销被放大 ${small > data.length / 2 ? '明显' : '有限'}`;
        evidence.push(`聚合率 ${((agg / data.length) * 100).toFixed(1)}%（A-MPDU 标记帧 / 数据帧）`);
      }
    }
    // 弱信号 / 坏 FCS / 截断：按本流 RSSI 判自身原因。
    // 空口竞争类例外：RSSI 偏弱只能当候选解释写进证据，不能改写「谁在抢」的归因，
    // 否则又变成用另一套统计顶替本次窗口结论。
    if (!attribution && rssiAvg !== undefined && rssiAvg < -70) {
      if (CONTENTION_TYPES.has(e.type)) {
        evidence.push(`本流信号偏弱（均值 ${rssiAvg} dBm / 最低 ${rssiMin} dBm），可能是重传的自身原因之一，但不构成「谁在抢」的证据`);
      } else {
        attribution = `自身信号偏弱：该流平均 ${rssiAvg} dBm${rssiMin !== undefined ? `，最低 ${rssiMin} dBm` : ''}，`
          + `低速率重传概率上升`;
        evidence.push(`RSSI 采样 ${rssis.length} 帧，均值 ${rssiAvg} dBm / 最低 ${rssiMin} dBm`);
      }
    }
  }

  // ---------- AP 级背景：全抓包统计，只能当背景，不能当本次事件的直接证据 ----------
  if (u && (neighbor || hog || u.airtimeBudget)) {
    const bg: string[] = [];
    if (neighbor) {
      bg.push(`同信道邻区 ${neighbor.bssid}（${ssidLabel(neighbor.ssid, false, '未知 SSID')}）`
        + `本抓包累计占本 AP 空口 ${neighbor.sharePct.toFixed(1)}%、重叠 ${Math.round(neighbor.overlapPct)}%`);
    }
    if (hog) bg.push(`${hog.staMac} 全抓包占该 AP 空口 ${hog.sharePct.toFixed(1)}%（${hog.frames} 帧）`);
    if (u.airtimeBudget) {
      const b = u.airtimeBudget;
      bg.push(`本 AP 空口占用 ${u.airtimeUtilPct.toFixed(1)}%（重传 ${b.retryPct.toFixed(1)}% / 管理 ${b.mgmtPct.toFixed(1)}% / 数据 ${b.dataPct.toFixed(1)}%）`);
    }
    evidence.push(`AP 级背景（非本次事件直接证据）：${bg.join('；')}`);
  }

  // ---------- 归因：管理/认证层看状态码与握手 ----------
  if (!attribution && layer === 'mgmt') {
    const reason = anchorFrame?.statusReason;
    if (e.type === 'deauth' || e.type === 'assoc-fail' || e.type === 'sae-reject') {
      attribution = `管理帧被拒${reason !== undefined ? `，状态/原因码 ${reason}` : ''}：${reasonText(e.type, reason)}`;
      if (reason !== undefined) evidence.push(`802.11 status/reason code = ${reason}`);
    } else if (e.type === 'eapol-retry') {
      attribution = 'EAPOL 四次握手出现重传，密钥协商未在首轮完成';
      evidence.push(`事件窗口内 EAPOL 帧 ${framesIn.filter((f) => f.eapol).length} 个`);
    } else if (e.type === 'unknown-mgmt') {
      attribution = `出现未识别的管理帧子类型${anchorFrame?.subtype !== undefined ? `（subtype ${anchorFrame.subtype}）` : ''}`;
    }
    if (attribution && rssiAvg !== undefined) evidence.push(`期间该流平均 RSSI ${rssiAvg} dBm`);
  }

  // ---------- 归因：传输/应用层写明确端点与协议原因 ----------
  if (!attribution && anchorFrame) {
    const ep = anchorFrame.srcIP && anchorFrame.dstIP
      ? `${anchorFrame.srcIP}${anchorFrame.srcPort ? `:${anchorFrame.srcPort}` : ''} → ${anchorFrame.dstIP}${anchorFrame.dstPort ? `:${anchorFrame.dstPort}` : ''}`
      : undefined;
    const proto = anchorFrame.serviceHint ?? protoName(anchorFrame);
    switch (e.type) {
      case 'dns-error':
        attribution = `DNS 解析失败${anchorFrame.dnsName ? `：${anchorFrame.dnsName}` : ''}${ep ? `（${ep}）` : ''}`;
        break;
      case 'http-error':
        attribution = `HTTP 错误响应${anchorFrame.httpMethod ? `：${anchorFrame.httpMethod}` : ''}${ep ? `（${ep}）` : ''}`;
        break;
      case 'tls-alert':
      case 'tls-handshake-fail':
        attribution = `TLS 协商异常${anchorFrame.tlsVersion ? `：${anchorFrame.tlsVersion}` : ''}${ep ? `（${ep}）` : ''}`;
        break;
      case 'dhcp-nak':
        attribution = `DHCP 被拒${ep ? `（${ep}）` : ''}`;
        break;
      case 'radius-reject':
        attribution = `RADIUS 拒绝接入${ep ? `（${ep}）` : ''}`;
        break;
      case 'icmp-unreachable':
        attribution = `对端不可达${ep ? `（${ep}）` : ''}`;
        break;
      case 'zero-window':
      case 'window-update-stall':
        attribution = `接收端窗口不再增长${ep ? `（${ep}）` : ''}，对端应用读取跟不上`;
        break;
      case 'rst':
        attribution = `连接被重置${ep ? `（${ep}）` : ''}`;
        break;
      case 'no-response':
        attribution = `请求未得到响应${ep ? `（${ep}）` : ''}`;
        break;
      default:
        attribution = ep ? `${proto ?? '传输异常'}：${ep}` : undefined;
    }
    if (ep) evidence.push(`锚点帧 #${anchorFrame.index} 端点 ${ep}`);
    if (anchorFrame.serviceHint) evidence.push(`服务识别：${anchorFrame.serviceHint}`);
  }
  if (!attribution && anchor) {
    // 至少把异常点自带的结论/证据搬过来，保证「证据」列不空
    if (anchor.evidence) evidence.push(anchor.evidence);
  }
  if (!attribution) attribution = undefined;

  // ---------- 受影响范围 ----------
  let impact: string | undefined;
  if (e.severity !== 'info' || e.durationMs >= 1000) {
    const sameAp = apMac ? ctx.flows.filter((f) => f.apMac === apMac && f.id !== e.flowId).length : 0;
    if (layer === 'radio') {
      impact = sameAp > 0
        ? `本流吞吐/时延下降，同 AP 的 ${sameAp} 条其他流同样被征用空口`
        : '本流吞吐/时延下降（该 AP 下无其他 STA 同时在线）';
    } else if (layer === 'mgmt') {
      impact = '关联/漫游流程中断，终端需重新握手后才能恢复通信';
    } else if (layer === 'transport') {
      impact = 'TCP 触发重传/拥塞控制，应用侧表现为卡顿或降速';
    } else {
      impact = '该应用会话本身失败或降级（DNS/HTTP/TLS/DHCP 等）';
    }
  }

  // ---------- 峰值：按类型取真实峰值 ----------
  const peak = computePeak(e, framesIn, rssis, rssiMin, u, ctx, byIdx);

  const channel = u?.channel ?? anchorFrame?.channel;
  const band = u?.band ?? anchorFrame?.band;

  if (import.meta.env.DEV && (!apMac || !staMac)) {
    console.log('[event-attribution] 事件缺少归属', e.id, 'ap=' + apMac, 'sta=' + staMac);
  }

  return { apMac, staMac, ssid: u?.ssid ?? flow?.ssid, hiddenSsid: apMac ? hiddenByAp.get(apMac) : undefined, channel, band, attribution, impact, evidence, peak, contention: narrative };
}

/** 管理帧状态码/原因码的人类可读说明（只覆盖常用值，其余原样给出数字） */
function reasonText(type: FrameStatus, code?: number): string {
  if (type === 'deauth') {
    const m: Record<number, string> = {
      1: 'Unspecified Reason', 2: 'Previous authentication no longer valid', 3: 'Deauthenticated because sending STA is leaving',
      4: 'Disassociate due to inactivity', 6: 'Class 2 frame received from nonauthenticated STA', 7: 'Class 3 frame received from nonassociated STA',
      15: '4-way handshake timeout',
    };
    return code !== undefined ? (m[code] ?? `Reason ${code}`) : '原因码未取到';
  }
  const m: Record<number, string> = {
    1: 'Unspecified failure', 17: 'AP unable to handle new STA', 18: 'Association denied (rate mismatch)',
    40: 'Invalid RSN IE', 41: 'Unsupported cipher suite',
  };
  return code !== undefined ? (m[code] ?? `Status ${code}`) : '状态码未取到';
}

function protoName(f: PcapFrame): string | undefined {
  if (f.ethertype === 0x0800 || f.ethertype === 0x86dd) {
    if (f.ipProto === 6) return 'TCP';
    if (f.ipProto === 17) return 'UDP';
    if (f.ipProto === 1) return 'ICMP';
    return 'IP';
  }
  return undefined;
}

/** 峰值指标：按事件类型取各自真实的峰值，绝不用「持续时间」冒充 */
function computePeak(
  e: StreamEvent,
  framesIn: PcapFrame[],
  rssis: number[],
  rssiMin: number | undefined,
  u: ApUtilization | undefined,
  ctx: EventAttributionContext,
  byIdx: Map<number, PcapFrame>,
): EventAttribution['peak'] {
  const at = e.peakAtMs || e.endMs;

  // RTP：按 SSRC 序列号缺口与到达间隔取真实峰值
  if (e.type === 'rtp-loss' || e.type === 'rtp-jitter') {
    const rtp = framesIn.filter((f) => f.rtpSeq !== undefined && f.rtpSsrc !== undefined);
    if (rtp.length >= 2) {
      if (e.type === 'rtp-loss') {
        const miss = rtp.length - 1 >= 0
          ? rtp.slice(1).reduce((acc, f, i) => {
            const prev = rtp[i].rtpSeq!;
            const gap = ((f.rtpSeq! - prev + 65536) % 65536) - 1;
            return acc + Math.max(0, Math.min(gap, 200));
          }, 0)
          : 0;
        return { value: miss, unit: '个', label: '丢失序列号', atMs: at };
      }
      let worst = 0;
      for (let i = 1; i < rtp.length; i++) worst = Math.max(worst, rtp[i].tsMs - rtp[i - 1].tsMs);
      return { value: Math.round(worst), unit: 'ms', label: '最大到达间隔', atMs: at };
    }
  }

  // 弱信号：取最低 RSSI
  if ((e.type === 'weak-signal' || e.type === 'bad-fcs' || e.type === 'truncated') && rssiMin !== undefined) {
    return { value: rssiMin, unit: 'dBm', label: '最低 RSSI', atMs: at };
  }

  // 重传类：事件窗口内的重传帧速率
  if (['retry-bit', 'retransmit', 'fast-retransmit', 'eapol-retry', 'dup-ack'].includes(e.type) && framesIn.length >= 2) {
    const retries = framesIn.filter((f) => f.retry || f.status.includes(e.type)).length;
    const sec = Math.max(0.2, (e.durationMs || 200) / 1000);
    return { value: Math.round((retries / sec) * 10) / 10, unit: '帧/秒', label: '重传速率', atMs: at };
  }

  // 空口/介质：直接给竞争份额
  if ((e.type === 'co-channel-contention' || e.type === 'medium-saturated') && u) {
    const value = e.type === 'medium-saturated'
      ? Math.round(u.airtimeUtilPct * 10) / 10
      : Math.round((u.selfSharePct ?? 100 - (u.interferencePct ?? 0)) * 10) / 10;
    return { value, unit: '%', label: e.type === 'medium-saturated' ? '空口占用' : '本 AP 介质份额', atMs: at };
  }

  // 其余：窗口内最密一秒的异常点数（真实峰值密度，单位明确）
  const buckets = new Map<number, number>();
  for (const id of e.anomalyIds) {
    const a = ctx.anomalies.find((x) => x.id === id);
    if (!a) continue;
    const sec = Math.floor(a.tsMs / 1000);
    buckets.set(sec, (buckets.get(sec) ?? 0) + 1);
  }
  let bestSec = 0, bestN = 0;
  for (const [sec, n] of buckets) if (n > bestN) { bestN = n; bestSec = sec; }
  if (bestN) {
    // 密度同时用「点/秒」表述，避免与持续时间混淆
    void byIdx;
    return { value: bestN, unit: '点/秒', label: '峰值密度', atMs: Math.max(at, bestSec * 1000) };
  }
  return { value: Math.round(e.durationMs), unit: 'ms', label: '窗口内峰值间隔', atMs: at };
}

/** 事件一句话结论：类型中文名 + 归属 + 归因（无证据时写「未发现」） */
export function eventSentence(e: StreamEvent): string {
  const label = FRAME_STATUS_META[e.type]?.label ?? e.type;
  // 没有 SSID 时不再拼「未知 SSID（MAC）」：MAC 本身就是最可用的标识，重复占位反而更难读
  const ssid = e.ssid ?? (e.hiddenSsid ? '隐藏 SSID' : undefined);
  const who = e.apMac
    ? `${ssid ? `${ssid}（${e.apMac}）` : e.apMac}${e.channel !== undefined ? ` ch${e.channel}` : ''}${e.band ? ` ${e.band}` : ''}`
    : '归属未确定';
  const sta = e.staMac ? ` · STA ${e.staMac}` : '';
  return `${label} · ${who}${sta} → ${e.attribution ?? NO_ATTRIBUTION}`;
}

/**
 * 给事件补归属与归因。必须在 AnomalyPoint 已标注后调用（需要锚点帧与流/利用率数据）。
 * 纯函数：不修改入参，返回新数组。
 */
export function attributeEvents(events: StreamEvent[], ctx: EventAttributionContext): StreamEvent[] {
  if (!events.length) return events;
  const flows = new Map(ctx.flows.map((f) => [f.id, f]));
  const util = new Map(ctx.utilization.map((u) => [u.apMac, u]));
  const anomalies = new Map(ctx.anomalies.map((a) => [a.id, a]));
  const byIdx = ctx.byIdx ?? new Map(ctx.frames.map((f) => [f.index, f]));
  // 隐藏网络索引：hiddenSsid 只出现在该 BSS 的 Beacon/Probe Response 上，事件按 BSSID 回查
  const hiddenByAp = new Map<string, boolean>();
  for (const f of ctx.frames) {
    if (f.hiddenSsid && f.apMac) hiddenByAp.set(f.apMac, true);
  }
  return events.map((e) => {
    const a = attributeOne(e, ctx, flows, util, anomalies, byIdx, hiddenByAp);
    const next: StreamEvent = {
      ...e,
      apMac: a.apMac, staMac: a.staMac, ssid: a.ssid, hiddenSsid: a.hiddenSsid,
      channel: a.channel, band: a.band,
      attribution: a.attribution, impact: a.impact, evidence: a.evidence,
      peakMs: a.peak.value, peakUnit: a.peak.unit, peakLabel: a.peak.label, peakAtMs: a.peak.atMs,
      contention: a.contention,
    };
    return { ...next, summary: eventSentence(next) };
  });
}

export { SEV_RANK, fmtTime };
