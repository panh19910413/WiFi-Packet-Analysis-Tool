// ============ STA-AP 流异常检测与结论映射 ============
import type { PcapFrame, StaApFlow, AnomalyPoint, FrameStatus } from '@/types/pcap';

type Ext = PcapFrame & { staMac?: string; apMac?: string; ssid?: string };

const TCP_FLAG = { FIN: 0x01, SYN: 0x02, RST: 0x04, PSH: 0x08, ACK: 0x10 };

/** 基于 seq/ack 的 TCP 重传与重复 ACK 标注（就地修改 frames） */
export function annotateTcp(frames: Ext[]): void {
  interface Conn { nextSeq: Map<string, number>; dupAck: Map<string, { ack: number; n: number }>; lastAct: number }
  const conns = new Map<string, Conn>();
  for (const f of frames) {
    if (f.ipProto !== 6 || f.tcpFlags === undefined || !f.srcIP) continue;
    const key = [f.srcIP, f.dstIP, f.srcPort, f.dstPort].sort().join('|');
    let c = conns.get(key);
    if (!c) { c = { nextSeq: new Map(), dupAck: new Map(), lastAct: f.tsMs }; conns.set(key, c); }
    // 流中断：同连接帧间隔 > 5s
    if (f.tsMs - c.lastAct > 5000 && c.nextSeq.size) f.status.push('timeout');
    c.lastAct = f.tsMs;
    const dirKey = `${f.srcIP}:${f.srcPort}`;
    const expected = c.nextSeq.get(dirKey);
    const payloadLen = Math.max(0, f.capturedLen - 24 - 20); // 粗略：802.11头+TCP头
    if (expected !== undefined && payloadLen > 0) {
      // 无法精确取 seq（简化解析），用启发式：retry-bit + 已有期望序列 → 重传
      if (f.retry) f.status.push('retransmit');
    }
    if (payloadLen > 0) c.nextSeq.set(dirKey, (expected ?? f.tsMs) + payloadLen);
    // 重复 ACK 启发：纯 ACK 且同方向连续多次
    if ((f.tcpFlags & TCP_FLAG.ACK) && payloadLen === 0) {
      const d = c.dupAck.get(dirKey);
      if (d) { d.n++; if (d.n >= 3) f.status.push('dup-ack'); }
      else c.dupAck.set(dirKey, { ack: 0, n: 1 });
    } else c.dupAck.delete(dirKey);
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

const SEV: Record<FrameStatus, 'critical' | 'warning' | 'info'> = {
  'rst': 'critical', 'deauth': 'critical', 'zero-window': 'critical', 'timeout': 'critical',
  'retransmit': 'warning', 'dup-ack': 'warning', 'tls-alert': 'warning', 'frag': 'warning',
  'weak-signal': 'warning', 'retry-bit': 'warning', 'slow-resp': 'warning',
  'truncated': 'info',
};

const CONCLUSION: Record<FrameStatus, { title: string; why: string }> = {
  'retransmit':  { title: 'TCP 重传', why: '同一数据段被重复发送，通常由丢包或 ACK 丢失引起；密集重传指向空口质量差或中间链路拥塞。' },
  'dup-ack':     { title: '重复 ACK ≥3', why: '接收端持续收到乱序段并反复确认同一序号，是快速重传的触发信号，说明存在中段丢包。' },
  'zero-window': { title: 'TCP 零窗口', why: '接收方通告窗口为 0，应用层读取速度跟不上，发送端被迫暂停——瓶颈在终端处理能力而非无线链路。' },
  'rst':         { title: '连接被 RST 重置', why: '一端强制断开连接，常见原因：端口未监听、防火墙拦截、服务端异常终止会话。' },
  'frag':        { title: 'IP 分片传输', why: 'MTU 偏小或路径 MTU 黑洞导致分片；任一分片丢失即整包重传，显著降低有效吞吐。' },
  'tls-alert':   { title: 'TLS Alert 告警', why: 'TLS 握手或会话被协议层中止，多为证书校验失败、版本不匹配或被安全设备干预。' },
  'deauth':      { title: '802.11 Deauth/Disassoc', why: 'STA 被 AP 主动踢出或异常断开；短时间高频出现需排查认证失败、强干扰或伪 AP 攻击。' },
  'weak-signal': { title: '弱信号覆盖', why: 'radiotap 显示 RSSI 低于 -70dBm，边缘覆盖下 MCS 降级、重传率上升，速率骤降。' },
  'retry-bit':   { title: '空口重传位', why: '802.11 retry 标志置位，该帧在无线介质上至少第二次发送，反映信道质量或隐藏节点问题。' },
  'slow-resp':   { title: '服务器响应缓慢', why: '请求到首个响应字节超过 200ms，瓶颈在服务端处理或回源链路，非本地 Wi-Fi。' },
  'timeout':     { title: '流长时间静默', why: '同一 TCP 会话出现 >5s 无包间隔，疑似 NAT 超时、终端休眠或链路闪断。' },
  'truncated':   { title: '帧被截断', why: 'snaplen 小于实际帧长，深度解析受限；建议重新抓包时加大快照长度。' },
};

/** 主检测：返回按时间排序的异常点列表 */
export function detectAnomalies(frames: Ext[], flows: StaApFlow[], byIdx: Map<number, Ext>): AnomalyPoint[] {
  annotateTcp(frames);
  annotateSlowResp(frames);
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
        continue; // 合并进上一个异常点
      }
      if (seen.has(`${bucket}|${f.index}`)) continue;
      seen.add(`${bucket}|${f.index}`);
      const meta = CONCLUSION[st];
      const ctxStart = Math.max(1, f.index - 10);
      const ctxEnd = Math.min(frames.length, f.index + 10);
      const related = collectRelated(byIdx, f, ctxStart, ctxEnd);
      out.push({
        id: `A${out.length + 1}`, flowId: fid, frameIndex: f.index, type: st,
        severity: SEV[st], title: meta.title, conclusion: meta.why,
        evidence: buildEvidence(f, related), contextStart: ctxStart, contextEnd: ctxEnd, tsMs: f.tsMs,
      });
      if (out.length > 400) return out; // 上限保护
    }
  }
  return out.sort((a, b) => a.tsMs - b.tsMs);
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
  if (f.dir === 'ul') parts.push('上行 STA→AP');
  else if (f.dir === 'dl') parts.push('下行 AP→STA');
  if (related.length) parts.push(`上下文关联 ${related.length} 帧`);
  return parts.join(' · ') || `帧 #${f.index}`;
}
