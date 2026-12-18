// ============ 测试数据 demo 库（轻量入口）============
// 场景元数据保留在本文件；13 个场景的合成代码按组拆到 ./demo-scenarios/*.ts，
// 首次使用某场景时才动态 import 对应 chunk → 部署后支持使用过程中按需增量下载。
import type { FrameStatus } from '@/types/pcap';
import type { ScenarioBuilders } from './demo-synth';

export interface DemoScenario {
  id: string;
  name: string;
  desc: string;
  fileName: string;
  highlights: FrameStatus[];
  hint: string;
  /** 所属场景组模块（懒加载 chunk） */
  group: keyof typeof scenarioLoaders;
}

// ---------- 场景组动态加载器（首次使用某场景时才下载对应 chunk）----------
const scenarioLoaders = {
  airMgmt: () => import('./demo-scenarios/air-mgmt'),
  transport: () => import('./demo-scenarios/transport'),
  appLayer: () => import('./demo-scenarios/app-layer'),
  rf: () => import('./demo-scenarios/rf'),
  sixGhz: () => import('./demo-scenarios/six-ghz'),
  wpa3: () => import('./demo-scenarios/wpa3'),
  transportExt: () => import('./demo-scenarios/transport-ext'),
  mgmtExt: () => import('./demo-scenarios/mgmt-ext'),
  eapolDecrypt: () => import('./demo-scenarios/eapol-decrypt'),
  audio: () => import('./demo-scenarios/audio'),
} as const;

const groupCache = new Map<string, ScenarioBuilders>();

/** 载入场景组 chunk（已加载则命中缓存，不重复下载） */
async function loadGroup(group: keyof typeof scenarioLoaders): Promise<ScenarioBuilders> {
  const hit = groupCache.get(group);
  if (hit) return hit;
  const mod = await scenarioLoaders[group]();
  groupCache.set(group, mod.builders);
  return mod.builders;
}

export const DEMO_SCENARIOS: DemoScenario[] = [
  { id: 'deauth-flood', name: 'Deauth 攻击风暴', desc: 'AP 侧连续发送 Deauthenticate（reason 2/7），随后终端重连。识别踢站攻击与强制重连行为。', fileName: 'demo_deauth_flood.pcap', highlights: ['deauth'], hint: '管理/认证层过滤下查看连续 Deauth 帧与 reason code。', group: 'airMgmt' },
  { id: 'assoc-reject', name: '关联拒绝 / 认证失败', desc: 'STA 发起 Authentication 与 Association Request，AP 返回非零 status code（12/17），终端反复重试无法入网。', fileName: 'demo_assoc_reject.pcap', highlights: ['assoc-fail'], hint: '管理/认证层查看 Assoc Response 的 statusReason 字段。', group: 'airMgmt' },
  { id: 'tcp-retransmit', name: 'TCP 重传与快重传', desc: '下行链路丢包导致大量重传位帧与重复 ACK 触发的快重传链，空口质量恶化时最常见。', fileName: 'demo_tcp_retransmit.pcap', highlights: ['retransmit', 'fast-retransmit', 'dup-ack'], hint: '传输层观察同 Seq 号重复出现与 dup-ack 计数。', group: 'transport' },
  { id: 'zero-window', name: '零窗口与窗口停滞', desc: '接收端 TCP 窗口收缩为 0，发送端被迫停发；伴随 Window Update 反复不增长，典型的端侧缓冲耗尽。', fileName: 'demo_zero_window.pcap', highlights: ['zero-window', 'window-update-stall'], hint: '传输层查看 window=0 帧与其后的窗口停滞序列。', group: 'transport' },
  { id: 'dns-fail', name: 'DNS 解析异常', desc: '终端对可疑域名反复查询、部分查询 1 秒内无任何响应（请求无响应），拖慢业务首包时延。', fileName: 'demo_dns_fail.pcap', highlights: ['no-response'], hint: '应用层查看 DNS 查询与缺失回包的配对。', group: 'appLayer' },
  { id: 'http-error', name: 'HTTP 5xx 服务异常', desc: '明文 HTTP 业务出现 502/503 连续错误响应，配合上下文可定位网关回源失败的时间段。', fileName: 'demo_http_error.pcap', highlights: ['http-error'], hint: '应用层查看 HTTP 状态码与 Host 归属。', group: 'appLayer' },
  { id: 'tls-fail', name: 'TLS 握手失败', desc: 'Client Hello 携带 SNI 后服务端直接回 TLS Alert（handshake failure），证书或协议版本协商类故障。', fileName: 'demo_tls_fail.pcap', highlights: ['tls-handshake-fail', 'tls-alert'], hint: '应用层展开 TLS 记录可见 alert description。', group: 'appLayer' },
  { id: 'dhcp-nak', name: 'DHCP NAK 地址冲突', desc: '终端迁移网段后仍请求旧 IP，服务器回 DHCP NAK 强制重新发现，表现为反复获取地址失败。', fileName: 'demo_dhcp_nak.pcap', highlights: ['dhcp-nak'], hint: '应用层 UDP 67/68 端口查看消息类型。', group: 'appLayer' },
  { id: 'weak-signal', name: '弱信号高重传', desc: '边缘覆盖区域终端持续以低速率收发，retry 位密集出现，吞吐塌方的典型空口特征。', fileName: 'demo_weak_signal.pcap', highlights: ['retry-bit'], hint: '空口层结合证据行中的重传位统计查看。', group: 'rf' },
  { id: 'beacon-probe', name: 'Beacon/Probe 扫描全景', desc: '多 SSID Beacon（含信道信息）与终端 Probe Request 扫描，用于环境信道占用与隐藏网排查体验。', fileName: 'demo_beacon_probe.pcap', highlights: [], hint: '载入后切到「AP 资源利用率」视图查看各 BSSID 空口占比。', group: 'rf' },
  { id: 'co-channel-interference', name: '同信道邻区竞争（多 AP）', desc: '音频房间的 AP 与隔壁 AP 同处 36 信道同时发流，另有 44 信道 AP 作对照。验证「别的 AP 抢走多少空口」的量化口径。', fileName: 'demo_cochannel_interference.pcap', highlights: ['retry-bit'], hint: '「AP 资源利用率」视图展开卡片，看邻区竞争块与介质竞争份额。', group: 'rf' },
  { id: 'wifi6e-6g-deauth', name: '6GHz Deauth 攻击风暴（WiFi 6E）', desc: '6GHz 频段 AP（信道 37 / 5950+ MHz）连续发送 Deauthenticate 踢站，终端被迫重连。验证 6G 环境下的管理帧攻击识别与频段归属。', fileName: 'demo_wifi6e_deauth.pcap', highlights: ['deauth'], hint: '载入后在「AP 资源利用率」查看 6G 频段徽标；空口层过滤看连续 Deauth 帧。', group: 'sixGhz' },
  { id: 'wifi7-6g-mlo-stall', name: '6GHz 高重传与窗口停滞（WiFi 7）', desc: 'WiFi 7 6GHz 宽频链路（信道 93）边缘覆盖下 retry 位密集、TCP 窗口收缩为 0，吞吐塌方。验证 6G 数据面异常与频段统计。', fileName: 'demo_wifi7_6g_stall.pcap', highlights: ['retry-bit', 'zero-window', 'window-update-stall'], hint: '传输层查看 window=0 序列；AP 视图确认该 BSSID 归属 6G 频段。', group: 'sixGhz' },
  { id: 'wifi6e-6g-assoc-reject', name: '6GHz 关联拒绝（WiFi 6E）', desc: '终端向 6GHz SSID 发起认证与关联，AP 返回非零 status code（12/17），反复重试无法入网。验证 6G 管理/认证层故障定位。', fileName: 'demo_wifi6e_assoc_reject.pcap', highlights: ['assoc-fail'], hint: '管理/认证层展开 Assoc Response 的 statusReason；AP 视图显示 6G 徽标。', group: 'sixGhz' },
  { id: 'wpa3-sae-reject', name: 'WPA3 SAE 认证被拒（6GHz）', desc: '终端以 SAE(algo=3) 反复认证，AP 返回 status=1（口令错误/anti-clogging），无法入网；对照另一台正常终端跑流量。', fileName: 'demo_wpa3_sae_reject.pcap', highlights: ['sae-reject'], hint: '空口层查看 Authentication 帧的 algo/status 字段与 sae-reject 标注。', group: 'wpa3' },
  { id: 'owe-transition', name: 'OWE 增强开放过渡（6GHz）', desc: '开放网络启用 OWE(algo=4)，旧终端前两次认证被拒(status=12)后降级成功，验证 OWE 过渡兼容行为。', fileName: 'demo_owe_transition.pcap', highlights: ['sae-reject'], hint: '空口层对比同一 STA 的 Auth 序列：先拒绝后成功的状态码变化。', group: 'wpa3' },
  { id: 'tcp-rst-frag', name: 'RST 重置与 IP 分片', desc: '服务端对未监听端口直接回 RST 终止会话；同时下行大包被 MF 分片传输，任一分片丢失即整包重传。', fileName: 'demo_tcp_rst_frag.pcap', highlights: ['rst', 'frag'], hint: '传输层查看 RST 标志帧与 flags=MF 的分片序列。', group: 'transportExt' },
  { id: 'slow-silent-flow', name: '慢响应 / 流静默 / Keepalive / 挥手异常', desc: '请求→响应 RTT 超 200ms、同连接 6s 无包、空闲纯 ACK 探测、重复 FIN 无法完成四次挥手、段乱序到达——传输层长尾问题合集。', fileName: 'demo_slow_silent_flow.pcap', highlights: ['slow-resp', 'timeout', 'keepalive', 'fin-wait', 'out-of-order'], hint: '时序视图观察请求-响应间隔与静默空洞。', group: 'transportExt' },
  { id: 'arp-dns-loss', name: 'ARP/DNS 无响应与 ICMP 不可达', desc: '网关 ARP 探查与 DNS 查询均石沉大海（假连接），另有 ICMP Destination Unreachable 反馈目标缺席。', fileName: 'demo_arp_dns_loss.pcap', highlights: ['no-response', 'icmp-unreachable'], hint: '应用层查看 ARP Op=1 无回包与 ICMP type 3 帧。', group: 'transportExt' },
  { id: 'rf-mgmt-ext', name: 'A-MSDU 聚合异常与 RADIUS 拒绝', desc: 'QoS 帧声明 A-MSDU 但长度越界（固件封装 bug），802.1X 认证收到 RADIUS Access-Reject（准入失败）。', fileName: 'demo_rf_mgmt_ext.pcap', highlights: ['amsdu-anomaly', 'radius-reject'], hint: '空口/应用层分别查看 order 位超长帧与 UDP 1812 Code=3。', group: 'mgmtExt' },
  { id: 'ps-poll-stall', name: 'PS-Poll 超时与未知管理帧', desc: '省电终端 PS-Poll 唤醒后 AP 缓存队列无应答（唤醒收包延迟大），并混入规范外的管理帧子类型。', fileName: 'demo_ps_poll_stall.pcap', highlights: ['ps-poll-timeout', 'unknown-mgmt'], hint: '空口层查看 PS-Poll 帧后的静默窗口与 subtype 7 异常帧。', group: 'mgmtExt' },
  { id: 'bad-fcs-gtk', name: 'FCS 误码帧与 GTK 更新失败', desc: 'Radiotap 标记 CRC 校验失败的物理层误码帧；AP 下发组播密钥后长时间无组播恢复（GTK rekey fail）。', fileName: 'demo_bad_fcs_gtk.pcap', highlights: ['bad-fcs', 'gtk-rekey-fail'], hint: '载入后切「解密明文」视图前先确认 EAPOL 握手列表出现。', group: 'mgmtExt' },
  { id: 'multi-sta-audio-saturated', name: '多 STA 音频 + 空口打满', desc: '4 台音频终端各跑一路 20ms RTP（PCMU/8000Hz），隔壁 AP 同处 36 信道持续抢介质；中途出现整段丢包与排队抖动。', fileName: 'demo_multi_sta_audio_saturated.pcap', highlights: ['rtp-loss', 'rtp-jitter', 'medium-saturated', 'co-channel-contention'], hint: '应用层看 RTP 丢包/抖动结论；AP 视图看介质饱和与邻区抢占份额。', group: 'audio' },
  { id: 'audio-small-packet', name: '小包低频（空口开销吃满）', desc: '单台终端 10ms 一包、载荷仅 80 字节：带宽占用极低，但每帧前导 20µs + SIFS 16µs + ACK 24µs 的固定开销是有效传输的 2 倍以上，空口被开销吃满，EDCA 竞争加剧导致重传率飙升。', fileName: 'demo_audio_small_packet.pcap', highlights: ['retry-bit', 'ampdu-disabled'], hint: '异常事件里看重传与聚合关闭；指标导出里对比「单帧空口µs」与吞吐，确认瓶颈在固定开销而非带宽。', group: 'audio' },
  { id: 'audio-ampdu-off', name: 'A-MPDU 聚合关闭', desc: '两台终端各一路音频，帧量充足但 Radiotap 未标记聚合位，每个小包独占一次信道竞争与 ACK，聚合率 0%。', fileName: 'demo_audio_ampdu_off.pcap', highlights: ['ampdu-disabled'], hint: '空口层查看「聚合关闭」结论；指标导出里看聚合率列。', group: 'audio' },
  { id: 'eapol-decrypt', name: 'WPA2 四次握手与加密流量', desc: '完整 WPA2-SAE 外四次握手（msg1~msg4）+ CCMP 加密业务帧。口令 testpass123 / SSID DemoWiFi，可在解密面板输入口令验证端到端解密。', fileName: 'demo_eapol_decrypt.pcap', highlights: [], hint: '在「解密明文」视图输入口令 testpass123 后点击安装密钥，观察密文帧还原为 HTTP 明文。', group: 'eapolDecrypt' },
];

/** 按场景 id 异步生成 pcap ArrayBuffer（首次调用触发对应场景组 chunk 的增量下载） */
export async function buildDemoPcap(id: string): Promise<ArrayBuffer | null> {
  const sc = DEMO_SCENARIOS.find((s) => s.id === id);
  if (!sc) return null;
  const builders = await loadGroup(sc.group);
  const fn = builders[id];
  return fn ? fn() : null;
}
