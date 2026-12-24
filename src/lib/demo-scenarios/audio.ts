// 多 STA 音频房间场景组（动态 chunk，按需增量下载）
// 定位：用户真实工况是「多台音频终端挂同一个 AP，UDP 实时流卡顿」。
// 这三个场景把「空口打满 / 小包低频 / 聚合关闭」三种典型根因分别做出来，
// 让 RTP 丢包、RTP 抖动、聚合关闭三类新异常可以直接点开体验，不必先准备抓包。
import {
  assembleRadiotap, STA1, STA2, AP, GW,
  type ScenarioBuilders, type FSeqAt, type DemoFrameInput,
} from '../demo-synth';

/** 音频房间里的第三、第四台终端：多 STA 单 AP 才是真实工况 */
const STA3 = 'B8:27:EB:4C:71:0D';
const STA4 = 'F0:18:98:3A:22:C6';
/** 隔壁会议室 AP：同处 36 信道，是「介质被分走」的常见来源 */
const NEI_AP = '9C:2F:71:B8:44:36';
const NEI_STA = '6C:4B:90:1D:22:7E';

/** 音频终端 IP（与 MAC 一一对应，便于按流核对） */
const STA_IP: Record<string, string> = {
  [STA1]: '192.168.1.51',
  [STA2]: '192.168.1.52',
  [STA3]: '192.168.1.53',
  [STA4]: '192.168.1.54',
};

/** 构造一个 RTP 包（PCMU/8000Hz，20ms 一包 = 160 采样） */
function rtpPayload(seq: number, ts: number, ssrc: number, samples = 160): Uint8Array {
  const p = new Uint8Array(12 + samples);
  p[0] = 0x80; // V=2, P=0, X=0, CC=0
  p[1] = 0x00; // M=0, PT=0 (PCMU)
  p[2] = (seq >> 8) & 0xff;
  p[3] = seq & 0xff;
  p[4] = (ts >>> 24) & 0xff;
  p[5] = (ts >>> 16) & 0xff;
  p[6] = (ts >>> 8) & 0xff;
  p[7] = ts & 0xff;
  p[8] = (ssrc >>> 24) & 0xff;
  p[9] = (ssrc >>> 16) & 0xff;
  p[10] = (ssrc >>> 8) & 0xff;
  p[11] = ssrc & 0xff;
  // 载荷填可辨识的音频样点（0x55 = 静音电平）
  p.fill(0x55, 12);
  return p;
}

/** 单台音频终端的一路 RTP 流参数 */
interface AudioStream {
  sta: string;
  ssrc: number;
  /** 上行端口（终端 → 服务器） */
  sport: number;
  /** 服务器端口 */
  dport: number;
}

const STREAMS: AudioStream[] = [
  { sta: STA1, ssrc: 0x1a2b3c01, sport: 5004, dport: 5004 },
  { sta: STA2, ssrc: 0x1a2b3c02, sport: 5006, dport: 5004 },
  { sta: STA3, ssrc: 0x1a2b3c03, sport: 5008, dport: 5004 },
  { sta: STA4, ssrc: 0x1a2b3c04, sport: 5010, dport: 5004 },
];

/** 生成一路 RTP 帧（上行：终端 → 服务器），TID 6 = AC_VO 语音优先级 */
function rtpFrame(s: AudioStream, seq: number, ts: number, retry = false): DemoFrameInput {
  return {
    dir: 'ul', sta: s.sta, ap: AP, udp: true, qosTid: 6,
    srcIP: STA_IP[s.sta], dstIP: GW,
    sport: s.sport, dport: s.dport,
    payload: rtpPayload(seq, ts, s.ssrc),
    retry,
  };
}

export const builders: ScenarioBuilders = {
  /**
   * 多 STA 音频 + 空口打满：4 台终端各 20ms 一路 RTP，隔壁 AP 同信道再抢一份介质。
   * 预期结论：介质饱和 + 邻区抢占 + RTP 丢包/抖动同时出现，是「带宽够但就是卡」的完整证据链。
   * 帧量按真实工况给足（每周期 4 路音频 + 邻区大流量），否则空口利用率撑不到饱和线。
   */
  'multi-sta-audio-saturated': () => {
    const fr: FSeqAt[] = [];
    const N = 150; // 150 个 20ms 周期 ≈ 3s 音频
    // 拥塞窗口：第 70 周期起邻区视频流把介质长期占住，一直到抓包结束。
    // 为什么必须「持续到末尾」而不是「突发几拍后恢复」：RFC 3550 的 J 是 1/16 平滑值，
    // α=1/16 下每拍只向真实排队幅度靠拢 6%，尖峰过去后还会继续衰减——
    // 若拥塞结束后再录十几拍，J 会从 45ms 掉回 28ms（低于 30ms 告警线），
    // 这份抓包就看不到抖动结论。真实场景也常常是「用户还在卡的时候就停止抓包了」。
    const CONGEST_FROM = 70;
    for (let i = 0; i < N; i++) {
      const congested = i >= CONGEST_FROM;
      // 邻区：MCS0/20MHz(6.5Mbps) 的 1500B 大包单帧约 1.97ms 空口。
      // 常态 8 帧/周期（16ms）留出空口给音频；拥塞窗口 30 帧（约 59ms）——
      // 介质被打满后音频帧只能排在邻区后面，每拍稳定多等约 40ms，
      // 于是「带宽够、时延却涨上去」，这正是 RTP 抖动的物理来源。
      // rateMbps 必须显式给：否则合成侧按帧长启发式填 144Mbps，利用率凭空缩水二十倍。
      const neighCount = congested ? 30 : 8;
      const pushNeighbor = () => {
        for (let j = 0; j < neighCount; j++) {
          fr.push({
            dt: 0.002, freq: 5180, sig: -72, rateMbps: 6.5,
            f: {
              dir: 'dl', sta: NEI_STA, ap: NEI_AP, dstIP: '192.168.2.30', srcIP: GW,
              sport: 443, dport: 51000 + i * 40 + j, payload: 1500,
            },
          });
        }
      };
      const pushAudio = () => {
        for (let k = 0; k < STREAMS.length; k++) {
          const s = STREAMS[k];
          // 丢包：第 50~56 包与第 100~105 包整段缺失，模拟介质排队超时被丢弃
          const dropped = (i >= 50 && i <= 56) || (i >= 100 && i <= 105);
          if (dropped) continue;
          // 4 台终端在一个 20ms 周期里各有 1 包，间隔 0.5ms（同 STA 相邻包 ≈ 周期长度 20ms，
          // 与 RTP 时间戳 160 采样一一对应）
          fr.push({
            dt: 0.0005, freq: 5180, sig: -52,
            f: rtpFrame(s, 1000 + i, 160000 + i * 160, i % 17 === 0),
          });
        }
      };
      // 音频先发、邻区随后占满：本拍音频发完后介质被邻区接管，
      // 下一拍音频要等邻区 59ms 发完才能上介质 → 到达间隔稳定多出约 40ms。
      pushAudio();
      pushNeighbor();
    }
    if (import.meta.env.DEV) {
      console.log(
        `[demo:multi-sta-audio-saturated] 帧=${fr.length} 周期=${N} 拥塞起始=${CONGEST_FROM} ` +
          `（拥塞期邻区 ${30} 帧/周期 @6.5Mbps，常态 8 帧/周期）`,
      );
    }
    return assembleRadiotap(fr, { freq: 5180, width: 20, sig: -52 });
  },

  /**
   * 小包低频：单台终端 10ms 一包但载荷极小（G.711 窄带 80 字节）。
   *
   * 802.11 协议层面的抖动来源（不是人为插延迟）：
   * 1) 每帧固定开销远大于有效载荷——20MHz/LGI 前导 20µs + SIFS 16µs + ACK 24µs = 60µs，
   *    而 80B 载荷在 24Mbps 下只占 27µs，固定开销是有效传输的 2 倍以上；
   * 2) 固定开销把信道占用放大后，EDCA 竞争加剧，ACK 更容易因碰撞/干扰丢失；
   * 3) ACK 丢失触发重传：原帧发完 → 等 SIFS+ACK 超时 → DIFS + 随机退避（CW 翻倍）→ 重发，
   *    该帧的到达时间因此比正常帧晚「一次完整发送 + 退避窗口」，且退避是随机的；
   * 4) RFC 3550 的 J 对「均匀拉长」不敏感（dArr≈dTs 时 D≈0），
   *    只有部分包被随机推迟才会累积抖动——这正是重传/退避的物理效果。
   *
   * 因此这里不插人为延迟，而是让重传帧承担真实的退避+重发时间惩罚（见 assembleRadiotap 的 retryPenaltyUs）。
   */
  'audio-small-packet': () => {
    const fr: FSeqAt[] = [];
    const s = STREAMS[0];
    for (let i = 0; i < 300; i++) {
      // 第 120~180 包：小包把空口开销吃满，竞争加剧导致 ACK 频繁丢失、重传率飙升。
      // 重传帧的到达时间由 assembleRadiotap 按 802.11 退避时序自动推迟。
      const congested = i >= 120 && i <= 180;
      const retry = congested ? i % 2 === 0 : i % 23 === 0;
      fr.push({
        dt: 0.01, freq: 5180, sig: -55,
        f: {
          dir: 'ul', sta: s.sta, ap: AP, udp: true, qosTid: 6,
          srcIP: STA_IP[s.sta], dstIP: GW,
          sport: s.sport, dport: s.dport,
          // 80 字节载荷：帧长小到前导与 ACK 开销远大于有效数据
          payload: rtpPayload(2000 + i, 320000 + i * 80, s.ssrc, 80),
          retry,
        },
      });
    }
    return assembleRadiotap(fr, { freq: 5180, width: 20, sig: -55 });
  },

  /**
   * A-MPDU 聚合关闭：两台终端各 20ms 一路音频，帧量足够但 Radiotap 未标记聚合， 
   * 每个小包都要独占一次信道竞争与 ACK——聚合率 0%，触发「聚合关闭」判定。
   */
  'audio-ampdu-off': () => {
    const fr: FSeqAt[] = [];
    const N = 120;
    for (let i = 0; i < N; i++) {
      for (let k = 0; k < 2; k++) {
        const s = STREAMS[k];
        // 聚合关闭后每个小包都要单独竞争信道，排队延迟累积成抖动；
        // 同样需要足够幅度与持续包数才能让 1/16 平滑值越过告警线
        const late = i >= 50 && i <= 110 ? 200 : 0;
        fr.push({
          dt: 0.008 + late / 1000, freq: 5180, sig: -50,
          f: rtpFrame(s, 3000 + i, 480000 + i * 160, i % 19 === 0),
        });
      }
    }
    return assembleRadiotap(fr, { freq: 5180, width: 20, sig: -50 });
  },
};
