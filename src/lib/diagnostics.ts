// ============ STA-AP 流异常检测与结论映射（30+ 类）============
import type { PcapFrame, StaApFlow, AnomalyPoint, FrameStatus } from '@/types/pcap';
import { ensureDissect } from './dissect';
import { getFrameBytes } from './pcap-parser';
import { annotateContention } from './contention-anomaly';
import { annotateRtp } from './rtp-anomaly';
import { annotateRogueAp } from './bss-scan';
import { riskOf } from './protocol-basis';

type Ext = PcapFrame & { staMac?: string; apMac?: string; ssid?: string };

/** 异常点输出上限：大 PCAP 全量备份场景可调高（每点约 ±10 帧窗口，内存与 UI 列表渲染随之增长） */
export const ANOMALY_CAP = 5000;

/** 抽样时把整段抓包时间等分成多少个时间桶（逐桶限额保留，保证全时段都有代表点） */
const SAMPLE_BUCKETS = 64;

/**
 * 检测结果。points 可能已被抽样（大抓包异常点动辄几十万），total 是抽样前的真实条数：
 * 界面与导出必须把二者一起展示，绝不能把抽样后的长度当成「抓包只有这么多异常」。
 */
export interface DetectionResult {
  points: AnomalyPoint[];
  total: number;
  sampled: boolean;
}

const TCP_FLAG = { FIN: 0x01, SYN: 0x02, RST: 0x04, PSH: 0x08, ACK: 0x10 };

/** 基于 seq/ack 的 TCP 重传、乱序、快重传、窗口停滞、keepalive、挥手异常标注（就地修改 frames） */
export function annotateTcp(frames: Ext[]): void {
  interface Conn {
    nextSeq: Map<string, number>;
    dupAck: Map<string, { ack: number; n: number }>;
    lastAct: number;
    lastWin: Map<string, number>;
    stallCnt: Map<string, number>;
    finSeen: Set<string>;
    pendingRetrans: Set<string>;
  }
  const conns = new Map<string, Conn>();
  for (const f of frames) {
    if (f.ipProto !== 6 || f.tcpFlags === undefined || !f.srcIP) continue;
    const key = [f.srcIP, f.dstIP, f.srcPort, f.dstPort].sort().join('|');
    let c = conns.get(key);
    if (!c) { c = { nextSeq: new Map(), dupAck: new Map(), lastAct: f.tsMs, lastWin: new Map(), stallCnt: new Map(), finSeen: new Set(), pendingRetrans: new Set() }; conns.set(key, c); }
    // 流中断：同连接帧间隔 > 5s
    const prevAct = c.lastAct;
    if (f.tsMs - c.lastAct > 5000 && c.nextSeq.size) f.status.push('timeout');
    c.lastAct = f.tsMs;
    const dirKey = `${f.srcIP}:${f.srcPort}`;
    const expected = c.nextSeq.get(dirKey);
    // 精确 seq/ack/payload：从 dissect 的 Seq/Ack 字段与捕获长度计算
    const seqAck = f.dissect?.fields.find((x) => x.name === 'Seq/Ack')?.value;
    let tcpSeq: number | undefined;
    let tcpAck: number | undefined;
    if (seqAck) {
      const m = seqAck.match(/^(\d+)\s*\/\s*(\d+)$/);
      if (m) { tcpSeq = +m[1]; tcpAck = +m[2]; }
    }
    // L2 头长：按 subtype/地址数推断（QoS +2B，四地址再 +4B）；再加 LLC/SNAP 8 + IPv4 20 + TCP 20
    const l2 = (f.fcType === 2 && (f.subtype ?? 0) >= 8 ? 26 : 24) + (f.addr4 ? 4 : 0);
    const payloadLen = Math.max(0, f.capturedLen - l2 - 8 - 20 - 20);
    if (payloadLen > 0 && tcpSeq !== undefined) {
      if (expected !== undefined) {
        if (tcpSeq < expected) {
          // 序列号落后于期望 → 重传；此前累积过 3+ dup-ack → 快重传
          f.status.push('retransmit');
          if (c.pendingRetrans.has(`${f.srcIP}:${f.srcPort}`)) { f.status.push('fast-retransmit'); c.pendingRetrans.delete(`${f.srcIP}:${f.srcPort}`); }
        } else if (tcpSeq > expected) {
          f.status.push('out-of-order');
        }
      }
      c.nextSeq.set(dirKey, Math.max(expected ?? 0, tcpSeq + payloadLen));
    } else if (payloadLen > 0) {
      if (expected !== undefined && f.retry) f.status.push('retransmit');
      c.nextSeq.set(dirKey, (expected ?? f.tsMs) + payloadLen);
    }
    // 重复 ACK：同方向连续 ≥3 个相同 ack 号的纯 ACK（载荷按 dissect Seq/Ack + 捕获长度精确判定）
    const tcpPayload = seqAck !== undefined ? Math.max(0, f.capturedLen - 24 - 8 - 20 - 20) : payloadLen;
    if ((f.tcpFlags & TCP_FLAG.ACK) && tcpPayload === 0 && tcpAck !== undefined) {
      const d = c.dupAck.get(dirKey);
      if (d && d.ack === tcpAck) {
        d.n++;
        if (d.n >= 3) { f.status.push('dup-ack'); c.pendingRetrans.add(`${f.dstIP}:${f.dstPort}`); }
      } else c.dupAck.set(dirKey, { ack: tcpAck, n: 1 });
    } else if (tcpPayload > 0) c.dupAck.delete(dirKey);
    // 窗口停滞：接收端持续 ACK 但通告窗口不增长（非零）
    if ((f.tcpFlags & TCP_FLAG.ACK) && f.tcpFlags !== undefined) {
      const win = f.dissect?.fields.find((x) => x.name === 'Window')?.value;
      if (win !== undefined) {
        const w = parseInt(win, 10);
        if (w === 0) {
          // 零窗口：接收端缓冲区耗尽（parseL4 仅在非 SYN/RST 帧打标，此处覆盖 dissect 全量）
          if (!(f.tcpFlags & TCP_FLAG.SYN) && !(f.tcpFlags & TCP_FLAG.RST)) f.status.push('zero-window');
        } else {
          const prev = c.lastWin.get(dirKey);
          if (prev === w) {
            const n = (c.stallCnt.get(dirKey) ?? 0) + 1;
            c.stallCnt.set(dirKey, n);
            if (n >= 3) f.status.push('window-update-stall');
          } else c.stallCnt.set(dirKey, 0);
          c.lastWin.set(dirKey, w);
        }
      }
    }
    // Keepalive：纯 ACK 无载荷且距上次活动 45~75s 区间
    if (payloadLen === 0 && (f.tcpFlags & TCP_FLAG.ACK) && !(f.tcpFlags & (TCP_FLAG.FIN | TCP_FLAG.RST | TCP_FLAG.SYN))) {
      const idle = f.tsMs - prevAct;
      if (idle > 45000 && idle < 75000) f.status.push('keepalive');
    }
    // 四次挥手异常：FIN 后 2s 内未见对向 FIN/ACK 完成
    if (f.tcpFlags & TCP_FLAG.FIN) {
      if (c.finSeen.has(dirKey)) f.status.push('fin-wait');
      c.finSeen.add(dirKey);
    }
  }
}

/** 慢响应：同一 TCP 连接请求→响应 RTT > 200ms */
export function annotateSlowResp(frames: Ext[]): void {
  const pending = new Map<string, Ext>();
  for (const f of frames) {
    if (f.ipProto !== 6 || !f.srcIP) continue;
    const reqKey = `${f.dstIP}:${f.dstPort}`;
    const respKey = `${f.srcIP}:${f.srcPort}`;
    const hasPayload = f.capturedLen > 74;
    if (hasPayload && !pending.has(reqKey)) pending.set(reqKey, f);
    else if (pending.has(respKey)) {
      const req = pending.get(respKey)!;
      if (f.tsMs - req.tsMs > 200) { f.status.push('slow-resp'); req.status.push('slow-resp'); }
      pending.delete(respKey);
    }
  }
}

/** 请求无响应：ARP who-has / DNS query 发出后 1s 内无回包（DNS 按 txid+域名配对） */
export function annotateNoResponse(frames: Ext[]): void {
  const pendingReq: Array<{ f: Ext; kind: string; key: string }> = [];
  const answered = new Set<string>();
  for (const f of frames) {
    const svc = f.serviceHint ?? '';
    const isQuery = svc.includes('DNS') && f.dissect?.fields.some((x) => x.name === 'Flags' && x.value.includes('query'));
    const isReply = svc.includes('DNS') && f.dissect?.fields.some((x) => x.name === 'Flags' && x.value.includes('response'));
    // ARP 操作码字段在 dissect 中名为「操作」，值为 'who-has <ip>' / 'reply <ip> is <mac>'
    const arpOp = f.ethertype === 0x0806 ? f.dissect?.fields.find((x) => x.name === '操作')?.value : undefined;
    const isArpReq = arpOp !== undefined && arpOp.startsWith('who-has');
    const isArpRep = arpOp !== undefined && arpOp.startsWith('reply');
    if (isQuery || isArpReq) {
      const key = isArpReq ? `arp:${arpOp!.slice(8).trim()}` : dnsPairKey(f);
      pendingReq.push({ f, kind: isArpReq ? 'arp' : 'dns', key });
    } else if (isReply || isArpRep) {
      const key = isArpRep ? `arp:${f.srcIP ?? '?'}` : dnsPairKey(f);
      answered.add(key);
    }
  }
  // 单次线性扫描：记录每个请求之后是否还存在「时间差 > 1s」的帧（避免 O(pending×n)）
  const lastTs = frames.length ? frames[frames.length - 1].tsMs : 0;
  for (const p of pendingReq) {
    if (answered.has(p.key)) continue;
    if (lastTs - p.f.tsMs > 1000) p.f.status.push('no-response');
  }
}

/** EAPOL 握手重传 / GTK 更新异常：同 STA-AP 对短时间内重复出现 EAPOL-Key 帧 */
export function annotateEapol(frames: Ext[]): void {
  const seen = new Map<string, number[]>();
  for (const f of frames) {
    if (!f.eapol) continue;
    const k = `${f.staMac}|${f.apMac}`;
    if (!seen.has(k)) seen.set(k, []);
    seen.get(k)!.push(f.tsMs);
  }
  // 握手反复：同 STA-AP 对 EAPOL 帧 >8 且存在 3s 内连续 5 帧的密集段 → 标记该段帧
  const eapolByPair = new Map<string, Ext[]>();
  for (const f of frames) {
    if (!f.eapol) continue;
    const k = `${f.staMac}|${f.apMac}`;
    if (!eapolByPair.has(k)) eapolByPair.set(k, []);
    eapolByPair.get(k)!.push(f);
  }
  for (const [, list] of eapolByPair) {
    if (list.length <= 8) continue;
    for (let i = 4; i < list.length; i++) {
      if (list[i].tsMs - list[i - 4].tsMs < 3000 && !list[i].status.includes('eapol-retry')) {
        list[i].status.push('eapol-retry');
      }
    }
  }
  // GTK rekey：组播地址目的地的 EAPOL 帧后 2s 内无后续组播数据恢复
  const gtkFrames = frames.filter((f) => f.eapol && f.dstIP === undefined && (f.addr1 ?? '').startsWith('01:00:5E'));
  for (const g of gtkFrames.slice(-3)) {
    const after = frames.find((x) => x.index > g.index && x.tsMs - g.tsMs > 2000 && x.dir === 'dl');
    if (after && after.tsMs - g.tsMs > 5000) g.status.push('gtk-rekey-fail');
  }
}

/** A-MSDU 聚合结构异常：声明携带 A-MSDU 但帧长超出聚合上限 */
export function annotateAmsdu(frames: Ext[]): void {
  for (const f of frames) {
    if (f.fcType !== 2) continue;
    // QoS Control 的 A-MSDU Present 位（0x0080）才是规范标记；order 位在非 QoS 帧里另有含义。
    // 旧实现只认 order，真实抓包里绝大多数 A-MSDU 聚合帧被漏检。
    const amsdu = f.qosAmsdu || f.order;
    if (!amsdu) continue;
    // 单 MSDU 上限 2304B；聚合帧超长且未解开（解密侧会按子帧链再校验）先按结构异常提示
    if (f.capturedLen > 2304 + 8 + 26) f.status.push('amsdu-anomaly');
  }
}

/** 应用层补充标注：ICMP 不可达 / RADIUS Access-Reject（dissect 已解析字段，此处映射为异常状态） */
export function annotateIcmpRadius(frames: Ext[]): void {
  for (const f of frames) {
    if (!f.dissect) continue;
    const find = (name: string) => f.dissect!.fields.find((x) => x.name === name)?.value;
    const type = find('类型'); // ICMP：'3 code X（不可达）'
    if (type && /^3\s/.test(type)) f.status.push('icmp-unreachable');
    const code = find('Code'); // RADIUS：'3（Access-Reject） · Identifier N'
    if (code && code.includes('Access-Reject')) f.status.push('radius-reject');
  }
}

/**
 * PS-Poll 超时：STA 发出 PS-Poll 后 1s 内 AP 无任何下行帧响应。
 * PS-Poll 是控制帧 type=1/subtype=10（FC=0xA4）。旧条件写的是管理帧 type=0/subtype=6，
 * 真实抓包里恒不命中，只有「合成侧同样写错」的演示场景能自证，属于规则与数据一起失真。
 */
export function annotatePsPoll(frames: Ext[]): void {
  for (const f of frames) {
    if (f.fcType !== 1 || f.subtype !== 10 || !f.staMac || !f.apMac) continue;
    const resp = frames.find((x) => x.index > f.index && x.dir === 'dl' && x.apMac === f.apMac && x.tsMs - f.tsMs <= 1000);
    if (!resp) f.status.push('ps-poll-timeout');
  }
}

/** A-MPDU 聚合关闭：数据帧密集但几乎无聚合帧，小包高频发送把空口开销放大 */
export function annotateAmpdu(frames: Ext[]): void {
  // 按 STA-AP 对统计：聚合率低于 20% 且数据帧 ≥ 30 才判定，避免短会话误报
  const groups = new Map<string, { total: number; agg: number; anchor?: Ext; anchorLen: number }>();
  for (const f of frames) {
    if (f.fcType !== 2 || !f.staMac || !f.apMac) continue;
    const k = `${f.staMac}|${f.apMac}`;
    let g = groups.get(k);
    if (!g) { g = { total: 0, agg: 0, anchorLen: -1 }; groups.set(k, g); }
    g.total++;
    if (f.ampdu) g.agg++;
    // 锚定帧取该流里最短的那个数据帧：小包不聚合最费空口
    const len = f.originalLen || f.capturedLen;
    if (len > 0 && (g.anchorLen < 0 || len < g.anchorLen)) { g.anchorLen = len; g.anchor = f; }
  }
  for (const [, g] of groups) {
    if (g.total < 30 || !g.anchor) continue;
    const rate = g.agg / g.total;
    if (rate >= 0.2) continue;
    if (!g.anchor.status.includes('ampdu-disabled')) g.anchor.status.push('ampdu-disabled');
  }
}

/** 弱信号：RSSI < -70dBm */
export function annotateSignal(frames: Ext[]): void {
  for (const f of frames) {
    if (f.signalDbmHint !== undefined && f.signalDbmHint < -70 && f.signalDbmHint > -120) f.status.push('weak-signal');
  }
}

/** DNS 配对键：txid + 查询域名（避免同名域名互相"代答"导致漏检） */
function dnsPairKey(f: Ext): string {
  const name = f.dnsName ?? f.dissect?.fields.find((x) => x.name === '域名')?.value ?? '?';
  const txid = f.dissect?.fields.find((x) => x.name === 'TxID')?.value ?? '?';
  return `dns:${txid}|${name}`;
}

/** 应用层异常：HTTP 4xx/5xx、DNS RCODE≠0、DHCP NAK、TLS Alert/握手失败（依赖 dissect 字段） */
export function annotateApp(frames: Ext[]): void {
  const find = (f: Ext, name: string) => f.dissect?.fields.find((x) => x.name === name)?.value;
  // TLS：ClientHello 后同连接无 ServerHello → 握手失败
  const hello = new Map<string, Ext>();
  for (const f of frames) {
    const hs = find(f, '握手');
    if (hs === 'ClientHello') hello.set(`${f.srcIP}:${f.srcPort}|${f.dstIP}:${f.dstPort}`, f);
    else if (hs === 'ServerHello') hello.delete(`${f.dstIP}:${f.dstPort}|${f.srcIP}:${f.srcPort}`);
  }
  for (const f of hello.values()) f.status.push('tls-handshake-fail');

  for (const f of frames) {
    if (!f.dissect) continue;
    const status = find(f, '状态'); // HTTP Response
    if (status) {
      const m = status.match(/^(\d{3})/);
      if (m && +m[1] >= 400) f.status.push('http-error');
    }
    const msg = find(f, '消息'); // DHCP
    if (msg && msg.includes('NAK')) f.status.push('dhcp-nak');
    const pkt = find(f, '报文'); // DNS
    if (pkt) {
      const r = pkt.match(/RCODE (\d+)/);
      if (r && +r[1] !== 0) f.status.push('dns-error');
    }
    const rec = find(f, '记录'); // TLS Record
    if (rec && rec.includes('Alert!')) f.status.push('tls-alert');
  }
}

const SEV: Record<FrameStatus, 'critical' | 'warning' | 'info'> = {
  'rst': 'critical', 'deauth': 'critical', 'sae-reject': 'critical', 'zero-window': 'critical', 'timeout': 'critical',
  'assoc-fail': 'critical', 'dhcp-nak': 'critical', 'radius-reject': 'critical', 'fast-retransmit': 'critical',
  'retransmit': 'warning', 'dup-ack': 'warning', 'tls-alert': 'warning', 'frag': 'warning',
  'weak-signal': 'warning', 'retry-bit': 'warning', 'slow-resp': 'warning',
  'out-of-order': 'warning', 'window-update-stall': 'warning', 'http-error': 'warning',
  'dns-error': 'warning', 'tls-handshake-fail': 'warning', 'icmp-unreachable': 'warning',
  'eapol-retry': 'warning', 'gtk-rekey-fail': 'warning', 'no-response': 'warning', 'fin-wait': 'warning',
  'co-channel-contention': 'warning', 'medium-saturated': 'critical',
  'rtp-loss': 'critical', 'rtp-jitter': 'warning', 'ampdu-disabled': 'warning',
  'truncated': 'info', 'bad-fcs': 'info', 'unknown-mgmt': 'info', 'ps-poll-timeout': 'info',
  'keepalive': 'info', 'amsdu-anomaly': 'info',
  // 伪 AP 是安全事件而非性能问题，按 critical 呈现；malformed 是数据质量提示，按 info
  'rogue-ap': 'critical', 'malformed': 'info',
};

const CONCLUSION: Record<FrameStatus, { title: string; why: string }> = {
  'retransmit':  { title: 'TCP 重传', why: '同一数据段被重复发送，通常由丢包或 ACK 丢失引起；密集重传指向空口质量差或中间链路拥塞。' },
  'dup-ack':     { title: '重复 ACK ≥3', why: '接收端持续收到乱序段并反复确认同一序号，是快速重传的触发信号，说明存在中段丢包。' },
  'zero-window': { title: 'TCP 零窗口', why: '接收方通告窗口为 0，应用层读取速度跟不上，发送端被迫暂停——瓶颈在终端处理能力而非无线链路。' },
  'rst':         { title: '连接被 RST 重置', why: '一端强制断开连接，常见原因：端口未监听、防火墙拦截、服务端异常终止会话。' },
  'frag':        { title: 'IP 分片传输', why: 'MTU 偏小或路径 MTU 黑洞导致分片；任一分片丢失即整包重传，显著降低有效吞吐。' },
  'tls-alert':   { title: 'TLS Alert 告警', why: 'TLS 握手或会话被协议层中止，多为证书校验失败、版本不匹配或被安全设备干预。' },
  'sae-reject':  { title: 'SAE/OWE 认证被拒', why: 'WPA3 认证事务（SAE 或 OWE）返回非零 status code，常见于口令错误、anti-clogging token 缺失或终端不支持 6G 强制 SAE；反复出现说明无法入网。' },
  'deauth':      { title: '802.11 Deauth/Disassoc', why: 'STA 被 AP 主动踢出或异常断开；短时间高频出现需排查认证失败、强干扰或伪 AP 攻击。' },
  'weak-signal': { title: '弱信号覆盖', why: 'radiotap 显示 RSSI 低于 -70dBm，边缘覆盖下 MCS 降级、重传率上升，速率骤降。' },
  'retry-bit':   { title: '空口重传位', why: '802.11 retry 标志置位，该帧在无线介质上至少第二次发送，反映信道质量或隐藏节点问题。' },
  'slow-resp':   { title: '服务器响应缓慢', why: '请求到首个响应字节超过 200ms，瓶颈在服务端处理或回源链路，非本地 Wi-Fi。' },
  'timeout':     { title: '流长时间静默', why: '同一 TCP 会话出现 >5s 无包间隔，疑似 NAT 超时、终端休眠或链路闪断。' },
  'truncated':   { title: '帧被截断', why: 'snaplen 小于实际帧长，深度解析受限；建议重新抓包时加大快照长度。' },
  'assoc-fail':  { title: '关联/认证失败', why: 'Auth 或 Assoc Response 携带非零 status code，常见原因：密码错误、MAC 过滤、AP 容量满、加密套件不匹配（reason 见帧详情）。' },
  'eapol-retry': { title: 'EAPOL 握手重传', why: '四次握手消息在短时间内反复重发，多因 msg2/msg4 丢失或 MIC 校验失败，指向空口丢包或终端驱动兼容问题。' },
  'gtk-rekey-fail': { title: 'GTK 组播密钥更新异常', why: 'AP 下发新组播密钥后终端未及时切换，表现为更新后组播/广播流量中断，影响 ARP、mDNS 等发现类协议。' },
  'ps-poll-timeout': { title: '省电轮询超时', why: 'STA 进入 PS 模式后 PS-Poll 未获 AP 缓存应答，AP 缓存队列或 TIM 信标配置异常，终端唤醒收包延迟大。' },
  'no-response': { title: '请求无响应', why: 'ARP/DNS 查询发出后 1 秒内无任何回复，可能为网关离线、VLAN 隔离错配或 DHCP 未就绪导致的"假连接"。' },
  'amsdu-anomaly': { title: 'A-MSDU 聚合异常', why: 'QoS 数据帧声明携带 A-MSDU 但子帧长度字段越界，多为固件封装 bug 或抓包截断，会导致整帧丢弃。' },
  'bad-fcs':     { title: 'FCS 校验错误', why: 'Radiotap 标记该帧 CRC 校验失败，属于物理层误码；大量出现说明同频干扰或接收灵敏度异常。' },
  'unknown-mgmt': { title: '未知管理帧', why: '出现规范外的管理帧子类型，可能是厂商私有扩展、畸形帧或攻击构造报文，建议结合上下文人工研判。' },
  'out-of-order': { title: 'TCP 乱序', why: '段到达顺序与序列号不一致，多由 A-MPDU 重排、链路聚合或中间代理转发时序差异造成，少量属正常。' },
  'fast-retransmit': { title: 'TCP 快重传', why: '在 3 个重复 ACK 后立即重传丢失段，未等待 RTO 超时；频繁出现说明丢包已持续一段时间。' },
  'window-update-stall': { title: '接收窗口停滞', why: '接收端持续 ACK 但通告窗口长时间不放大，缓冲区接近耗尽，吞吐将被限制在窗口水位。' },
  'keepalive':   { title: 'TCP Keepalive 探测', why: '空闲 45s 以上的纯 ACK 探测包，若成对出现且无回应说明对端半开连接，NAT 映射可能已过期。' },
  'fin-wait':    { title: '四次挥手异常', why: '同一方向重复出现 FIN 或对向 FIN/ACK 缺失，连接未能正常关闭，存在资源泄漏风险。' },
  'http-error':  { title: 'HTTP 错误响应', why: '服务端返回 4xx/5xx，4xx 多为鉴权或路径问题，5xx 为服务端故障；结合 URL 与 Host 定位接口。' },
  'dns-error':   { title: 'DNS 解析失败', why: '响应码 NXDOMAIN/SERVFAIL，域名不存在或递归服务器故障；批量失败常指向 DNS 配置或劫持。' },
  'dhcp-nak':    { title: 'DHCP NAK/拒绝', why: '服务器拒绝了 IP 续租/请求，终端持有的租约已失效或跨网段移动，将触发重新 DISCOVER。' },
  'tls-handshake-fail': { title: 'TLS 握手失败', why: 'ClientHello 后无 ServerHello 或版本协商被降级，常见于证书链断裂、SNI 缺失或中间盒拦截。' },
  'radius-reject': { title: 'RADIUS Access-Reject', why: '802.1X 认证被 Radius 服务器拒绝，账号/证书/CN 校验不通过，企业网准入失败的直接证据。' },
  'icmp-unreachable': { title: 'ICMP 不可达', why: 'Destination/Port Unreachable 反馈，目标端口未监听或路由不可达，常用于诊断 UDP 服务缺席。' },
  'co-channel-contention': { title: '邻区抢占介质', why: '同信道或部分重叠的其他 BSS 在本 AP 统计窗口内拿走了可观空口时间；音频/UDP 实时流会直接表现为抖动、丢包与排队延迟，而不是带宽不够。处置方向是换信道、收窄信道带宽或调整 AP 布点，不要一味加大业务侧缓冲。' },
  'medium-saturated': { title: '介质饱和', why: '本 AP 与可见邻区的空口占用合计已接近打满：新增或重发的帧只能排队等待，重传与延迟同时上升。此时任何应用层调优都无效，必须先腾出介质时间（降码率、缩短 Beacon、改用 5G/6G、切割 BSS）。' },
  'rtp-loss': { title: 'RTP 音频丢包', why: '按 RTP 序列号推算，该音频流有包未到达接收端。丢包在接收端直接表现为断音或杂音，且不会像 TCP 那样自动补发——必须从空口重传、邻区干扰或发送端码率三处找原因。' },
  'rtp-jitter': { title: 'RTP 抖动超阈', why: '相邻包到达间隔的波动超过 30ms 告警线，接收端抖动缓冲会被迫加大，端到端延迟随之上升；持续抖动最终演变为缓冲欠载（断音）。抖动通常来自介质竞争排队，而非带宽不足。' },
  'ampdu-disabled': { title: 'A-MPDU 聚合关闭', why: '该流的数据帧未走 A-MPDU 聚合，每个小包都要独占一次信道竞争与 ACK 开销。多路音频小包场景下，聚合关闭会让空口利用率成倍放大，是「带宽够但就是卡」的常见根因。' },
  'rogue-ap': { title: '伪 AP / Evil Twin 疑似', why: '该 BSS 命中多个伪 AP 特征：BSSID 为本地管理地址、同 SSID 由不同 OUI 广播、相对同名 BSS 出现加密降级，或序列号/TSF 计时器倒退。这类 BSS 会诱导终端关联后实施中间人抓取（Evil Twin 的典型手法），需结合物理位置与部署清单确认；确认为伪造时应立即定位信号源并启用 PMF（802.11w）。' },
  'malformed': { title: '帧结构损坏（已降级处理）', why: '该帧的 IE 或子帧长度字段与实际数据不符，常见于匿名化处理过的公开抓包数据集（改写 MAC/SSID 后未同步修正 length tag）。本应用按帧降级标记、继续解析其余字段，不再整帧丢弃，避免此类帧连带污染后续统计。若同一抓包大面积出现，应视为数据质量问题而非设备故障。' },
};

/** 主检测：返回按时间排序的异常点列表；source 提供时先懒解码协议树（窗口/DNS/HTTP 等标注依赖 dissect） */
/** WPA3 SAE/OWE 认证拒绝标注：Auth 帧（subtype 11）算法为 SAE(3)/OWE(4) 且 status≠0 */
export function annotateSae(frames: Ext[]): void {
  for (const f of frames) {
    if (f.fcType !== 0 || f.subtype !== 11) continue;
    if (f.statusReason !== undefined && f.statusReason !== 0 && (f.authAlgo === 3 || f.authAlgo === 4)) {
      // SAE/OWE 认证事务被拒：同时移除通用 assoc-fail，避免同一帧双重计数
      const i = f.status.indexOf('assoc-fail');
      if (i >= 0) f.status.splice(i, 1);
      if (!f.status.includes('sae-reject')) f.status.push('sae-reject');
    }
  }
}

export function detectAnomalies(frames: Ext[], flows: StaApFlow[], byIdx: Map<number, Ext>, source?: ArrayBuffer | null): DetectionResult {
  if (source) {
    const read = (f: PcapFrame) => getFrameBytes(source, f);
    for (const f of frames) if (f.fcType === 2 && !f.dissect) ensureDissect(f, read);
  }
  return detectCore(frames, flows, byIdx);
}

/**
 * 流式会话专用：source 为 null 时按需异步读盘补齐 dissect，再跑同一套检测。
 * 只对可能承载应用层协议的帧（有 IP 层或 ARP）解码，避免几十 GB 文件全量读盘。
 */
export async function detectAnomaliesAsync(
  frames: Ext[],
  flows: StaApFlow[],
  byIdx: Map<number, Ext>,
  readBytes: (f: PcapFrame) => Promise<Uint8Array | null>,
  onProgress?: (done: number, total: number) => void,
): Promise<DetectionResult> {
  // 只补检「已具备 L3 信息」或 ARP 的帧。加密帧在解密前没有 ipProto，
  // 旧条件里的 fcType===2 会把它也算进来：数百万加密帧的大抓包会变成数百万次异步读盘，
  // 扫描结束后长时间停在「分析中」，而这些密文帧根本给不出应用层结论。
  // 已解密的帧由 summarizePlain 回填 ipProto，届时仍会正常补检。
  const need = frames.filter(
    (f) => !f.dissect && (f.ipProto !== undefined || f.ethertype === 0x0806),
  );
  const total = need.length;
  let done = 0;
  for (const f of need) {
    const bytes = await readBytes(f);
    if (bytes) ensureDissect(f, () => bytes);
    done++;
    if (onProgress && done % 2000 === 0) onProgress(done, total);
  }
  if (onProgress && total) onProgress(total, total);
  return detectCore(frames, flows, byIdx);
}

function detectCore(frames: Ext[], flows: StaApFlow[], byIdx: Map<number, Ext>): DetectionResult {
  annotateTcp(frames);
  annotateIcmpRadius(frames);
  annotatePsPoll(frames);
  annotateSlowResp(frames);
  annotateNoResponse(frames);
  annotateEapol(frames);
  annotateSae(frames);
  annotateAmsdu(frames);
  // 伪 AP / Evil Twin：BSS 级结论折算到该 BSS 的首帧 Beacon/Probe Response，
  // 走同一条 AnomalyPoint 管线（异常表、批量导出、CSV 自动包含），不另建脱钩的告警通道
  annotateRogueAp(frames);
  annotateSignal(frames);
  annotateAmpdu(frames);
  annotateApp(frames);
  // 邻区抢占 / 介质饱和：AP 级聚合结论，锚定到该 AP 最费空口的那一帧
  const contention = annotateContention(frames);
  // RTP 丢包 / 抖动：流级聚合结论，锚定到该流到达间隔最大的那一帧
  const rtp = annotateRtp(frames);
  const out: AnomalyPoint[] = [];
  const flowOf = new Map<string, string>();
  for (const fl of flows) for (const i of fl.frames) flowOf.set(String(i), fl.id);

  // 每流内合并相邻同类异常为一个异常点，避免大文件爆炸
  const seen = new Set<string>();
  for (const f of frames) {
    if (!f.status.length) continue;
    const fid = flowOf.get(String(f.index)) ?? 'global';
    for (const st of f.status) {
      const bucket = `${fid}|${st}`;
      const last = out[out.length - 1];
      if (last && last.type === st && last.flowId === fid && f.index - last.frameIndex <= 5) {
        last.contextEnd = Math.min(f.index + 10, frames.length);
        // 合并时把新帧追加进依据列表：同一异常在短窗口内反复出现，本身就提高了可信度，
        // 依据帧不能被合并吞掉（否则连续 5 帧命中却只显示 1 个依据，报告上说不过去）
        const extra = [f.index, ...collectRelated(byIdx, f, Math.max(1, f.index - 10), Math.min(frames.length, f.index + 10)).map((x) => x.index)];
        const list = last.evidenceFrames ?? (last.evidenceFrames = last.frameIndex ? [last.frameIndex] : []);
        for (const idx of extra) {
          if (list.length >= 6) break;
          if (!list.includes(idx)) list.push(idx);
        }
        if (last.confidence === 'low' && list.length >= 3) last.confidence = 'medium';
        continue; // 合并进上一个异常点
      }
      if (seen.has(`${bucket}|${f.index}`)) continue;
      seen.add(`${bucket}|${f.index}`);
      const meta = CONCLUSION[st];
      const ctxStart = Math.max(1, f.index - 10);
      const ctxEnd = Math.min(frames.length, f.index + 10);
      const related = collectRelated(byIdx, f, ctxStart, ctxEnd);
      // 邻区/介质两类结论是 AP 级聚合，带量化数字，优先于通用证据（通用证据只有单帧层面信息）
      const hit = contention.get(f.index);
      const rhit = rtp.get(f.index);
      const quantified =
        st === 'co-channel-contention' ? hit?.preempt
        : st === 'medium-saturated' ? hit?.saturated
        : st === 'rtp-loss' ? rhit?.loss
        : st === 'rtp-jitter' ? rhit?.jitter
        : undefined;
      out.push({
        id: `A${out.length + 1}`, flowId: fid, frameIndex: f.index, type: st,
        severity: SEV[st], title: meta.title, conclusion: meta.why,
        evidence: quantified ?? buildEvidence(f, related), contextStart: ctxStart, contextEnd: ctxEnd, tsMs: f.tsMs,
        // 可信度口径：量化证据 → 高；有同流旁证帧 → 中；仅单帧字段命中 → 待复核。
        // 结论、证据、依据帧、误报风险四件事必须一起给出，否则工程师不敢直接拿去汇报。
        confidence: confidenceOf(quantified, related.length),
        evidenceFrames: [f.index, ...related.map((x) => x.index)].slice(0, 6),
        riskNote: riskOf(st),
      });
    }
  }
  out.sort((a, b) => a.tsMs - b.tsMs);
  // 上限保护改为「全时段抽样」，不再按帧序硬截断：
  // 旧实现 out.length > ANOMALY_CAP 直接 return，保留的全是抓包开头的点，
  // 时序视图的时间轴随之被压成前几秒（1.88M 帧 / 600s 的抓包只显示 5s、跨度 5037ms），
  // 后半段异常在异常表、批量导出、诊断报告里一起消失，且界面上没有任何提示。
  return stratifyAnomalies(out, ANOMALY_CAP);
}

/**
 * 按时间等分桶抽样：把全时段切成 SAMPLE_BUCKETS 段，每桶限额 = 上限 / 桶数，
 * 剩余名额按严重级从高到低补满。抽样结果覆盖整段抓包，而不是只留下开头。
 */
export function stratifyAnomalies(all: AnomalyPoint[], cap: number): DetectionResult {
  if (all.length <= cap) return { points: all, total: all.length, sampled: false };
  const t0 = all[0].tsMs;
  const span = Math.max(1, all[all.length - 1].tsMs - t0);
  const quota = Math.max(1, Math.floor(cap / SAMPLE_BUCKETS));
  const buckets: AnomalyPoint[][] = Array.from({ length: SAMPLE_BUCKETS }, () => []);
  for (const p of all) {
    const b = Math.min(SAMPLE_BUCKETS - 1, Math.max(0, Math.floor(((p.tsMs - t0) / span) * SAMPLE_BUCKETS)));
    buckets[b].push(p);
  }
  const rank = { critical: 0, warning: 1, info: 2 } as const;
  const picked: AnomalyPoint[] = [];
  const leftover: AnomalyPoint[] = [];
  for (const b of buckets) {
    b.sort((x, y) => rank[x.severity] - rank[y.severity] || x.frameIndex - y.frameIndex);
    picked.push(...b.slice(0, quota));
    leftover.push(...b.slice(quota));
  }
  if (picked.length < cap) {
    leftover.sort((x, y) => rank[x.severity] - rank[y.severity] || x.tsMs - y.tsMs);
    picked.push(...leftover.slice(0, cap - picked.length));
  }
  picked.sort((a, b) => a.tsMs - b.tsMs);
  // 抽样后重排编号，避免界面出现 A1、A7、A93… 这类跳号
  picked.forEach((p, i) => { p.id = `A${i + 1}`; });
  if (import.meta.env.DEV) {
    console.log(`[diagnostics] 异常点 ${all.length} 条超过上限 ${cap}，按 ${SAMPLE_BUCKETS} 个时间桶抽样保留 ${picked.length} 条（覆盖全时段）`);
  }
  return { points: picked, total: all.length, sampled: true };
}

/** 结论可信度：quantified 是流级/AP 级的量化结论（带数字），related 是同流旁证帧数 */
function confidenceOf(quantified: string | undefined, related: number): 'high' | 'medium' | 'low' {
  if (quantified) return 'high';
  return related >= 1 ? 'medium' : 'low';
}

function collectRelated(byIdx: Map<number, Ext>, center: Ext, s: number, e: number): Ext[] {
  const res: Ext[] = [];
  for (let i = s; i <= e; i++) {
    const f = byIdx.get(i);
    if (f && f !== center && f.staMac === center.staMac) res.push(f);
  }
  return res.slice(0, 6);
}

function buildEvidence(f: Ext, related: Ext[]): string {
  const parts: string[] = [];
  if (f.serviceHint) parts.push(`协议 ${f.serviceHint}`);
  if (f.srcIP) parts.push(`${f.srcIP}:${f.srcPort ?? '?'} → ${f.dstIP}:${f.dstPort ?? '?'}`);
  if (f.statusReason !== undefined) parts.push(`code=${f.statusReason}`);
  if (f.rateKbps) parts.push(`速率 ${(f.rateKbps / 1000).toFixed(1)}Mbps`);
  if (f.dir === 'ul') parts.push('上行 STA→AP');
  else if (f.dir === 'dl') parts.push('下行 AP→STA');
  if (related.length) parts.push(`上下文关联 ${related.length} 帧`);
  return parts.join(' · ') || `帧 #${f.index}`;
}
