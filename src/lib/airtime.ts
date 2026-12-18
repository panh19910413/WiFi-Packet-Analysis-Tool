// ============ 空口时长原语（纯函数，无内部依赖）============
// 利用率分析与异常标注共用同一套折算口径：两处各写一份迟早会出现
// 「利用率面板显示 60%、异常判定却按 40% 触发」的不一致。
import type { PcapFrame } from '@/types/pcap';

/** 802.11n 单流 MCS0–31 在 20MHz/LGI 下的速率（Mbps）；MCS32 是 40MHz 复制模式，按 MCS0 处理 */
const HT_MCS_20 = [
  6.5, 13, 19.5, 26, 39, 52, 58.5, 65,
  13, 26, 39, 52, 78, 104, 117, 130,
  19.5, 39, 58.5, 78, 117, 156, 175.5, 195,
  26, 52, 78, 104, 156, 208, 234, 260,
];

/** SIFS 与一次 ACK / BlockAck 的典型空口时间（µs，含前导） */
const SIFS_US = 16;
const ACK_US = 24;
const BA_US = 32;
/** 控制帧（ACK/BA/CTS/RTS）与响应开销的单帧典型时长：这类帧本身也占空口 */
const CTL_US = 48;

/** 前端开销（µs）：Legacy 20 / HT-mixed 36 / VHT 40 */
function preambleUs(f: PcapFrame): number {
  const bw = f.chanWidthMHz ?? 20;
  if (bw >= 80) return 40;
  if (f.mcsKnown || (f.rateKbps ?? 0) > 54000) return 36;
  return 20;
}

/** 单帧发送速率（Mbps）：radiotap 实测优先，其次 MCS 表，最后按帧类型/长度给典型值 */
export function txRateMbps(f: PcapFrame): number {
  if (f.rateKbps && f.rateKbps > 0) return f.rateKbps / 1000;
  if (f.mcsKnown && f.mcsIndex !== undefined) {
    const bw = f.chanWidthMHz ?? 20;
    // 相对 20MHz 单流的带宽增益（40MHz≈2.08x、80MHz≈4.34x，均为单空间流近似）
    const scale = bw >= 80 ? 4.34 : bw >= 40 ? 2.08 : 1;
    return (HT_MCS_20[f.mcsIndex & 0x1f] ?? 65) * scale;
  }
  // 回退：仅影响缺 rate/MCS 字段的抓包（如部分合成样本）
  const bytes = f.originalLen || f.capturedLen;
  if (f.fcType === 0) return 6.5;
  if (f.fcType === 1) return 24;
  return bytes < 220 ? 24 : bytes < 700 ? 65 : 144;
}

/**
 * 单帧空口占用时间（µs）。
 * 组成：前导/PLCP 头 + 按实测速率折算的传输时间 + 一次响应开销（SIFS + ACK/BA）。
 * 重传帧实际占用两次发送，按 2 倍计——否则满 airtime 下重传的压力会被系统性低估。
 */
export function frameAirtimeUs(f: PcapFrame): number {
  const bytes = f.originalLen || f.capturedLen;
  const rate = Math.max(1, txRateMbps(f));
  // bytes*8 kbit ÷ Mbps = µs
  let us = preambleUs(f) + (bytes * 8) / rate;
  if (f.retry) us *= 2;
  if (f.fcType === 2) us += SIFS_US + (f.order ? BA_US : ACK_US);
  else us += CTL_US; // 管理帧/控制帧同样要占介质，旧模型完全没计
  return us;
}
