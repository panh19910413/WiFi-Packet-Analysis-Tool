/**
 * 异常检测：12 类规则，输出可定位到帧的异常点。
 * 导出：detectAnomalies(frames, streams): AnomalyPoint[]
 */
import type { AnomalyKind, AnomalyPoint, AnomalySeverity, StaApStream, WifiFrame } from "../types";

const WEAK_RSSI = -70;
const SLOW_RESPONSE_MS = 200;
const SILENT_GAP_MS = 3000;
const RETRY_BURST = 3;

interface Draft {
  kind: AnomalyKind;
  severity: AnomalySeverity;
  frame: WifiFrame;
  streamId: string;
  title: string;
  detail: string;
  evidence: string;
  related: number[];
  metric: string | null;
}

function streamOf(streams: StaApStream[], frame: WifiFrame): StaApStream | undefined {
  return streams.find((s) => s.sta === frame.src || s.sta === frame.dst || s.bssid === frame.bssid);
}

function ipKey(frame: WifiFrame): string | null {
  if (!frame.ip) return null;
  const proto = frame.ip.protoName;
  const ports = frame.tcp
    ? `${frame.tcp.srcPort}-${frame.tcp.dstPort}`
    : frame.udp
      ? `${frame.udp.srcPort}-${frame.udp.dstPort}`
      : "";
  return `${frame.ip.src}:${ports}>${frame.ip.dst}:${proto}`;
}

export function detectAnomalies(frames: WifiFrame[], streams: StaApStream[]): AnomalyPoint[] {
  const drafts: Draft[] = [];
  const push = (draft: Draft) => drafts.push(draft);

  const tcpSeen = new Map<string, { seq: number; frame: WifiFrame }>();
  const dupAckCount = new Map<string, { count: number; frames: number[]; last: WifiFrame }>();
  const lastByFlow = new Map<string, WifiFrame>();
  const retryRun = new Map<string, { count: number; frames: number[] }>();
  const synSeen = new Map<string, WifiFrame>();

  for (const frame of frames) {
    const stream = streamOf(streams, frame);
    const streamId = stream?.id ?? "";
    const key = ipKey(frame);

    // 1. 截断帧
    if (frame.truncated) {
      push({
        kind: "truncated-frame",
        severity: "info",
        frame,
        streamId,
        title: "帧被截断",
        detail: `捕获长度 ${frame.caplen}B 小于实际帧长 ${frame.wireLen}B，深度解析受限。建议重新抓包时加大快照长度（snaplen）。`,
        evidence: `caplen=${frame.caplen} < wirelen=${frame.wireLen}`,
        related: [frame.index],
        metric: `${frame.wireLen - frame.caplen}B 缺失`,
      });
    }

    // 2. 弱信号
    if (frame.rssi !== null && frame.rssi < WEAK_RSSI) {
      push({
        kind: "weak-signal",
        severity: frame.rssi < -80 ? "critical" : "warning",
        frame,
        streamId,
        title: "弱信号覆盖",
        detail: `RSSI ${frame.rssi}dBm 低于 ${WEAK_RSSI}dBm，边缘覆盖下 MCS 降级、重传率上升，速率骤降。`,
        evidence: `RSSI=${frame.rssi}dBm · 信道 ${frame.channel ?? "?"}`,
        related: [frame.index],
        metric: `${frame.rssi} dBm`,
      });
    }

    // 3. 空口重传位
    if (frame.retry) {
      const run = retryRun.get(streamId) ?? { count: 0, frames: [] };
      run.count += 1;
      run.frames.push(frame.index);
      retryRun.set(streamId, run);
      if (run.count === RETRY_BURST) {
        push({
          kind: "retry-bit",
          severity: "warning",
          frame,
          streamId,
          title: "空口重传位密集",
          detail: `连续 ${RETRY_BURST} 帧 Retry 标志置位，该帧在无线介质上至少第二次发送，反映信道质量或隐藏节点问题。`,
          evidence: `Retry=1 · 帧 ${run.frames.join(", ")}`,
          related: [...run.frames],
          metric: `${run.count} 帧连续`,
        });
      }
    } else {
      retryRun.set(streamId, { count: 0, frames: [] });
    }

    // 4. Deauth / Disassoc
    if (frame.frameType === "mgmt" && (frame.subtypeLabel === "Deauth" || frame.subtypeLabel === "Disassoc")) {
      push({
        kind: "deauth",
        severity: "critical",
        frame,
        streamId,
        title: "被 AP 主动踢出或异常断开",
        detail: `${frame.subtypeLabel} 帧由 ${frame.src} 发往 ${frame.dst}。短时间高频出现需排查认证失败、强干扰或伪 AP 攻击。`,
        evidence: `${frame.subtypeLabel} · ${frame.src} → ${frame.dst}`,
        related: [frame.index],
        metric: frame.subtypeLabel,
      });
    }

    // 5. EAPOL 握手告警
    if (frame.eapol && frame.eapol.msg === 4) {
      push({
        kind: "handshake-abort",
        severity: "info",
        frame,
        streamId,
        title: "四次握手完成",
        detail: "捕获到 EAPOL msg4，握手完整，可用于 WPA2 解密。",
        evidence: `EAPOL msg4 · replay=${frame.eapol.replay}`,
        related: [frame.index],
        metric: "msg4",
      });
    }

    if (!frame.ip) continue;

    // 6. IP 分片
    if (frame.ip.moreFrag || frame.ip.fragOffset > 0) {
      push({
        kind: "fragment",
        severity: "warning",
        frame,
        streamId,
        title: "分片传输",
        detail: "报文被分片，偏小或路径 MTU 黑洞导致分片；任一分片丢失即整包重传，显著降低有效吞吐。",
        evidence: `offset=${frame.ip.fragOffset} · MF=${frame.ip.moreFrag ? 1 : 0} · len=${frame.ip.totalLen}`,
        related: [frame.index],
        metric: `offset ${frame.ip.fragOffset}`,
      });
    }

    if (!frame.tcp) {
      lastByFlow.set(key ?? "", frame);
      continue;
    }

    const tcp = frame.tcp;

    // 7. RST 重置
    if (tcp.rst) {
      push({
        kind: "rst",
        severity: "critical",
        frame,
        streamId,
        title: "连接被 RST 重置",
        detail: "一端强制断开连接，常见原因：端口未监听、防火墙拦截、服务端异常终止会话。",
        evidence: `${frame.ip.src}:${tcp.srcPort} → ${frame.ip.dst}:${tcp.dstPort} RST`,
        related: [frame.index],
        metric: "RST",
      });
    }

    // 8. 零窗口
    if (tcp.win === 0 && !tcp.rst && !tcp.syn) {
      push({
        kind: "zero-window",
        severity: "warning",
        frame,
        streamId,
        title: "零窗口",
        detail: "接收方通告窗口为 0，应用层读取速度跟不上，发送端被迫暂停——瓶颈在终端处理能力而非无线链路。",
        evidence: `win=0 · ${frame.ip.src}:${tcp.srcPort} → ${frame.ip.dst}:${tcp.dstPort}`,
        related: [frame.index],
        metric: "win 0",
      });
    }

    // 9. 重传（同流同 seq 再次出现且带载荷）
    if (tcp.payloadLen > 0 && key) {
      const seen = tcpSeen.get(key);
      if (seen && seen.seq === tcp.seq) {
        push({
          kind: "retransmission",
          severity: "warning",
          frame,
          streamId,
          title: "TCP 重传",
          detail: "同一数据段被重复发送，通常由丢包或 ACK 丢失引起；密集重传指向空口质量差或中间链路拥塞。",
          evidence: `seq=${tcp.seq} 重复 · 首见于帧 #${seen.frame.index}`,
          related: [seen.frame.index, frame.index],
          metric: `seq ${tcp.seq}`,
        });
      } else {
        tcpSeen.set(key, { seq: tcp.seq, frame });
      }
    }

    // 10. 重复 ACK
    if (tcp.ackFlag && tcp.payloadLen === 0 && !tcp.syn && !tcp.fin && key) {
      const entry = dupAckCount.get(key) ?? { count: 0, frames: [], last: frame };
      if (entry.last.tcp?.ack === tcp.ack) {
        entry.count += 1;
        entry.frames.push(frame.index);
        if (entry.count === 3) {
          push({
            kind: "dup-ack",
            severity: "warning",
            frame,
            streamId,
            title: "重复 ACK",
            detail: "接收端持续收到乱序段并反复确认同一序号，是快速重传的触发信号，说明存在中段丢包。",
            evidence: `ack=${tcp.ack} 连续 ${entry.count} 次 · 帧 ${entry.frames.join(", ")}`,
            related: [...entry.frames],
            metric: `${entry.count}× ack ${tcp.ack}`,
          });
        }
      } else {
        entry.count = 0;
        entry.frames = [frame.index];
      }
      entry.last = frame;
      dupAckCount.set(key, entry);
    }

    // 11. 响应缓慢（SYN → 首个响应字节）
    if (tcp.syn && !tcp.ackFlag && key) {
      synSeen.set(key, frame);
    } else if (tcp.payloadLen > 0 && key) {
      const syn = synSeen.get(key);
      if (syn) {
        const deltaMs = (frame.ts - syn.ts) * 1000;
        if (deltaMs > SLOW_RESPONSE_MS) {
          push({
            kind: "slow-server",
            severity: "warning",
            frame,
            streamId,
            title: "服务器响应缓慢",
            detail: `请求到首个响应字节耗时 ${deltaMs.toFixed(0)}ms，超过 ${SLOW_RESPONSE_MS}ms，瓶颈在服务端处理或回源链路，非本地 Wi-Fi。`,
            evidence: `SYN #${syn.index} → 首字节 #${frame.index} · ${deltaMs.toFixed(0)}ms`,
            related: [syn.index, frame.index],
            metric: `${deltaMs.toFixed(0)} ms`,
          });
        }
        synSeen.delete(key);
      }
    }

    // 12. 流静默
    const prev = lastByFlow.get(key ?? "");
    if (prev && key) {
      const gapMs = (frame.ts - prev.ts) * 1000;
      if (gapMs > SILENT_GAP_MS) {
        push({
          kind: "stream-silent",
          severity: "info",
          frame,
          streamId,
          title: "流长时间静默",
          detail: `同一 TCP 会话出现 ${(gapMs / 1000).toFixed(1)}s 无包间隔，疑似 NAT 超时、终端休眠或链路闪断。`,
          evidence: `帧 #${prev.index} → #${frame.index} · 间隔 ${(gapMs / 1000).toFixed(1)}s`,
          related: [prev.index, frame.index],
          metric: `${(gapMs / 1000).toFixed(1)} s`,
        });
      }
    }
    lastByFlow.set(key ?? "", frame);
  }

  const severityRank: Record<AnomalySeverity, number> = { critical: 0, warning: 1, info: 2 };
  return drafts
    .sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || a.frame.ts - b.frame.ts)
    .map((draft, i) => ({
      id: `an-${i + 1}-${draft.kind}-${draft.frame.index}`,
      kind: draft.kind,
      severity: draft.severity,
      streamId: draft.streamId,
      frameIndex: draft.frame.index,
      ts: draft.frame.ts,
      title: draft.title,
      detail: draft.detail,
      evidence: draft.evidence,
      relatedFrames: draft.related,
      metric: draft.metric,
    }));
}
