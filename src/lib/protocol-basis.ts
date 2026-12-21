// ============ 协议依据表：每类异常结论的规范出处与判定口径 ============
// 定位：白盒测试与客户评审会问「你凭什么说这是异常」。结论卡只给「为什么」不够，
// 必须能追到具体协议条款（IEEE 802.11-2020 / RFC / 3GPP 等）与判定阈值来源。
// 本模块只做「类型 → 依据」的静态映射，不参与检测计算，因此可被 UI 与文档共用。
import type { FrameStatus } from '@/types/pcap';

/** 单条协议依据 */
export interface ProtocolBasis {
  /** 规范名称与条款号，如「IEEE 802.11-2020 §9.2.4.1.3」 */
  spec: string;
  /** 该条款规定的机制（一句话） */
  mechanism: string;
  /** 本应用据此如何判定（阈值/字段/口径） */
  criterion: string;
}

/**
 * 37 类异常的协议依据。
 * 约定：spec 必须能定位到条款；criterion 必须写清本应用实际用的字段与阈值，
 * 不允许出现「经验值」「调参得到」这类无法复核的表述。
 */
export const PROTOCOL_BASIS: Record<FrameStatus, ProtocolBasis> = {
  // ---------- radio：空口层 ----------
  'weak-signal': {
    spec: 'IEEE 802.11-2020 §17.3.10.1（OFDM 接收机灵敏度）+ §10.3.2（速率自适应）',
    mechanism: '接收电平低于调制编码方案所需灵敏度时，误码率上升，速率自适应算法下调 MCS。',
    criterion: 'Radiotap Antenna Signal < -70dBm 判为弱信号；-120dBm 以下视为无效读数丢弃。',
  },
  'retry-bit': {
    spec: 'IEEE 802.11-2020 §9.2.4.1.1（Frame Control Retry 位）+ §10.22（重传过程）',
    mechanism: '帧未被 ACK 确认时，发送端置 Retry 位重发；该位表示「至少第二次发送」。',
    criterion: 'Frame Control 高字节 bit3（0x08）置位即标记，不做次数推断。',
  },
  'bad-fcs': {
    spec: 'IEEE 802.11-2020 §9.2.4.8（FCS 字段）+ Radiotap Flags bit6（FCS failed）',
    mechanism: '接收端 FCS 校验失败时，Radiotap 标记该帧 CRC 错误，MAC 层直接丢弃。',
    criterion: 'Radiotap Flags bit6 置位判为 bad-fcs；帧内容仍保留供人工研判。',
  },
  'truncated': {
    spec: 'pcap 文件格式规范（snaplen 字段）+ IEEE 802.11-2020 §9.2.4（帧结构完整性）',
    mechanism: '抓包时 snaplen 小于实际帧长，超出部分未落盘，深度解析缺少字节。',
    criterion: 'capturedLen < originalLen 即判截断；协议树只解到已捕获字节。',
  },

  // ---------- mgmt：管理帧层 ----------
  'deauth': {
    spec: 'IEEE 802.11-2020 §9.3.3.3（Deauthentication）+ §9.3.3.5（Disassociation）',
    mechanism: 'AP 或 STA 主动终止认证/关联关系，携带 Reason Code 说明原因。',
    criterion: '管理帧 subtype 12（Deauth）/ 13（Disassoc）即标记，Reason Code 写入证据。',
  },
  'sae-reject': {
    spec: 'IEEE 802.11-2020 §12.4（SAE 认证）+ §9.3.3.7（Authentication 帧 Status Code）',
    mechanism: 'SAE/OWE 认证事务返回非零 Status Code，表示提交/确认被拒。',
    criterion: 'Auth 帧（subtype 11）authAlgo=3(SAE)/4(OWE) 且 statusReason≠0；同时移除通用 assoc-fail 避免双计。',
  },
  'assoc-fail': {
    spec: 'IEEE 802.11-2020 §9.3.3.6（Association Response）+ §9.4.1.7（Status Code）',
    mechanism: '关联/重关联响应携带非零 Status Code，表示 AP 拒绝建立关联。',
    criterion: 'AssocResp/ReassocResp 的 statusReason≠0；SAE/OWE 场景交由 sae-reject 归类。',
  },
  'eapol-retry': {
    spec: 'IEEE 802.1X-2020 §8（EAPOL 重传）+ IEEE 802.11-2020 §12.7.6（4-Way Handshake）',
    mechanism: '四次握手消息未被确认时按超时重传；msg2/msg4 丢失或 MIC 失败会反复重发。',
    criterion: '同一 STA-AP 对 EAPOL 帧 >8 且存在 3s 内连续 5 帧的密集段，标记该段末帧。',
  },
  'gtk-rekey-fail': {
    spec: 'IEEE 802.11-2020 §12.7.7（Group Key Handshake）',
    mechanism: 'AP 下发新 GTK 后，终端未完成切换，组播/广播流量中断。',
    criterion: '组播目的 EAPOL 帧后 5s 内无下行数据恢复，标记该 GTK 帧。',
  },
  'ps-poll-timeout': {
    spec: 'IEEE 802.11-2020 §11.2.1.2（PS-Poll 过程）+ §9.3.1.8（TIM 字段）',
    mechanism: 'STA 以 PS-Poll 索取 AP 缓存帧，AP 应在 SIFS 后立即回送缓存数据。',
    criterion: 'PS-Poll（控制帧 type=1/subtype=10，FC=0xA4）后 1s 内同 BSS 无任何下行帧，判为超时。',
  },
  'unknown-mgmt': {
    spec: 'IEEE 802.11-2020 §9.2.4.1.3（Type/Subtype 编码表）',
    mechanism: '管理帧 subtype 落在规范定义之外，属厂商私有扩展或畸形帧。',
    criterion: 'subtype 不在 0–15 已定义集合内即标记，交人工研判。',
  },
  'rogue-ap': {
    spec: 'IEEE 802.11-2020 §9.2.3.2（BSSID 分配）+ §12.5（RSN 能力）+ §11.1.3.1（TSF 计时器）',
    mechanism: '正规 AP 的 BSSID 取自负其责的全局唯一地址（bit1=0），TSF 与 12 位序列号单调递增；Evil Twin 用克隆 SSID 诱导终端关联，常见伪造 BSSID、重置计时器与加密降级。',
    criterion: '按 BSS 聚合后累计证据：BSSID 本地管理位置位（+30）、同 SSID 由不同 OUI 广播（+25）、同 SSID 其他 BSS 为 WPA2/WPA3 而本 BSS 为开放/WEP（+35）、序列号倒退 ≥3 次（+20）、TSF 倒退 ≥2 次（+15）、信标间隔超出 20–1000 TU（+10）；总分 ≥40 判为可疑，锚定到该 BSS 首帧 Beacon/Probe Response。',
  },
  'malformed': {
    spec: 'IEEE 802.11-2020 §9.3.3.1（Element 结构：ID/Length/Body）+ §10.12（MSDU 封装）',
    mechanism: 'Element 的 Length 字段必须与 Body 实际长度一致；匿名化或截断处理会破坏该一致性，导致后续元素整体错位。',
    criterion: 'IE 遍历时 Length 超出剩余字节，或 RSN 套件数 × 4 超出剩余长度，即标记 malformed；已解析的前序元素（SSID/信道）仍然采信，帧不丢弃。',
  },

  // ---------- transport：传输层 ----------
  'retransmit': {
    spec: 'RFC 9293 §3.4（TCP 重传）+ §3.8.1（序列号空间）',
    mechanism: '数据段未被 ACK 确认，发送端按 RTO 或快重传机制重发同一序列号。',
    criterion: '同方向 TCP seq 小于期望值即判重传；期望值按 seq + 载荷长度推进。',
  },
  'dup-ack': {
    spec: 'RFC 9293 §3.8.1（重复 ACK）+ §3.7.1（快重传触发）',
    mechanism: '接收端收到乱序段，反复确认同一序号，形成重复 ACK。',
    criterion: '同方向连续 ≥3 个相同 ack 号的纯 ACK（载荷为 0）标记。',
  },
  'fast-retransmit': {
    spec: 'RFC 9293 §3.7.1（Fast Retransmit）',
    mechanism: '收到 3 个重复 ACK 后立即重传丢失段，不等 RTO 超时。',
    criterion: '累积 dup-ack 后出现的重传帧同时标记 fast-retransmit。',
  },
  'out-of-order': {
    spec: 'RFC 9293 §3.4（段到达顺序）+ IEEE 802.11-2020 §10.25（A-MPDU 重排）',
    mechanism: '段到达顺序与序列号不一致，多由 A-MPDU 重排或中间代理转发时序差异造成。',
    criterion: 'TCP seq 大于期望值即标记；少量属正常，密集出现才需关注。',
  },
  'zero-window': {
    spec: 'RFC 9293 §3.8.6.1（零窗口通告）+ §3.8.6.2（窗口探测）',
    mechanism: '接收端缓冲区耗尽，通告窗口为 0，发送端必须暂停。',
    criterion: 'TCP Window=0 且非 SYN/RST 帧标记；瓶颈在终端处理能力而非无线链路。',
  },
  'window-update-stall': {
    spec: 'RFC 9293 §3.8.6.2.1（窗口更新）',
    mechanism: '接收端持续 ACK 但通告窗口长时间不放大，缓冲区接近耗尽。',
    criterion: '同方向连续 ≥3 次通告窗口值不变（非零）标记。',
  },
  'rst': {
    spec: 'RFC 9293 §3.5.2（RST 处理）',
    mechanism: '一端强制重置连接，立即释放会话。',
    criterion: 'TCP Flags RST（0x04）置位即标记。',
  },
  'fin-wait': {
    spec: 'RFC 9293 §3.5（连接关闭）+ §3.6（状态机）',
    mechanism: '正常关闭需双向 FIN/ACK 交换；同方向重复 FIN 或对向缺失说明未正常关闭。',
    criterion: '同方向重复出现 FIN 即标记 fin-wait。',
  },
  'keepalive': {
    spec: 'RFC 1122 §4.2.3.6（TCP Keep-Alive）',
    mechanism: '空闲连接定期发送 1 字节探测包（seq = 上次 seq - 1）确认对端存活。',
    criterion: '纯 ACK 无载荷且距上次活动 45–75s 区间标记。',
  },
  'frag': {
    spec: 'RFC 791 §3.1（Fragmentation）+ §3.2（Fragment Offset）',
    mechanism: 'IP 包超过 MTU 被分片；任一分片丢失即整包重传。',
    criterion: 'IP MF 位置位或 fragment offset ≠ 0 即标记。',
  },
  'slow-resp': {
    spec: 'RFC 9293 §3.7（RTO 估计）+ 应用层请求-响应语义',
    mechanism: '请求到首个响应字节耗时过长，瓶颈在服务端处理或回源链路。',
    criterion: '同连接请求→响应间隔 > 200ms 标记，请求与响应帧同时打标。',
  },
  'timeout': {
    spec: 'RFC 9293 §3.8.3（重传超时）+ NAT 会话老化（RFC 4787 §4.3）',
    mechanism: '会话长时间无包，可能 NAT 映射过期、终端休眠或链路闪断。',
    criterion: '同连接帧间隔 > 5s 标记。',
  },
  'no-response': {
    spec: 'RFC 826（ARP）+ RFC 1035 §4.1.1（DNS 查询/响应配对）',
    mechanism: 'ARP who-has 或 DNS query 发出后无对应回复，目标不可达或被隔离。',
    criterion: '请求后 1s 内无配对响应标记；DNS 按 TxID + 域名配对，ARP 按目标 IP 配对。',
  },
  'icmp-unreachable': {
    spec: 'RFC 792（ICMP Destination/Port Unreachable，Type 3/11）',
    mechanism: '路由或端口不可达时，中间设备/目标主机回送 ICMP 差错报文。',
    criterion: 'ICMP Type=3 或 11 标记，Code 写入证据。',
  },

  // ---------- app：应用层 ----------
  'tls-alert': {
    spec: 'RFC 8446 §6（Alert Protocol）',
    mechanism: 'TLS 会话被协议层中止，Alert 记录携带级别与描述。',
    criterion: 'TLS Content Type=21（Alert）标记。',
  },
  'tls-handshake-fail': {
    spec: 'RFC 8446 §4（Handshake Protocol）',
    mechanism: 'ClientHello 后未收到 ServerHello，握手无法推进。',
    criterion: '同连接有 ClientHello 但无对应 ServerHello 标记。',
  },
  'http-error': {
    spec: 'RFC 9110 §15（Status Code 分类）',
    mechanism: '服务端返回 4xx（客户端错误）或 5xx（服务端错误）。',
    criterion: 'HTTP 响应状态码 ≥400 标记。',
  },
  'dns-error': {
    spec: 'RFC 1035 §4.1.1（RCODE）+ RFC 2308（NXDOMAIN 缓存语义）',
    mechanism: '响应码非 0：NXDOMAIN 域名不存在，SERVFAIL 递归服务器故障。',
    criterion: 'DNS 响应 RCODE ≠ 0 标记。',
  },
  'dhcp-nak': {
    spec: 'RFC 2131 §4.3.2（DHCPNAK）',
    mechanism: '服务器拒绝客户端的 IP 请求/续租，终端租约失效或跨网段移动。',
    criterion: 'DHCP Message Type=6（NAK）标记。',
  },
  'radius-reject': {
    spec: 'RFC 2865 §4.2（Access-Reject）+ IEEE 802.1X-2020 §7（EAP over RADIUS）',
    mechanism: 'RADIUS 服务器拒绝认证请求，账号/证书/CN 校验不通过。',
    criterion: 'RADIUS Code=3（Access-Reject）标记。',
  },
  'amsdu-anomaly': {
    spec: 'IEEE 802.11-2020 §9.3.2.2（A-MSDU Subframe 结构）+ §9.2.4.1.1（Order 位）',
    mechanism: 'QoS 数据帧 Order 位置位表示携带 A-MSDU，子帧长度字段须与实际字节一致。',
    criterion: 'Order 置位且帧长 > 2304+8+26（A-MSDU 上限 + SNAP + QoS 头）标记。',
  },

  // ---------- 空口竞争与实时流（本应用扩展结论）----------
  'co-channel-contention': {
    spec: 'IEEE 802.11-2020 §10.3.2（DCF/EDCA 信道接入）+ §11.1（BSS 与同信道共存）',
    mechanism: '同信道/部分重叠 BSS 共享同一介质时间，本 BSS 的退避与 DIFS 等待被拉长。',
    criterion: '可见邻区占统计窗口 ≥12%（PREEMPT_FOREIGN_PCT），按中心频点 + 带宽算占频重叠。',
  },
  'medium-saturated': {
    spec: 'IEEE 802.11-2020 §10.3.2（介质竞争）+ §10.22（重传与退避翻倍）',
    mechanism: '介质时间被本 AP 与邻区合计占满，新增帧只能排队，重传与延迟同时上升。',
    criterion: '本 AP 空口利用率 + 邻区占用 ≥85%（SATURATION_TOTAL_PCT）。',
  },
  'rtp-loss': {
    spec: 'RFC 3550 §5.1（RTP 序列号）+ §6.4.1（丢包率估算）',
    mechanism: '序列号不连续表示包未到达接收端；UDP 不重传，直接表现为断音。',
    criterion: '按扩展序列号推算期望包数，丢包率 ≥1% 告警、≥5% 判严重。',
  },
  'rtp-jitter': {
    spec: 'RFC 3550 §6.4.1（Interarrival Jitter，J += (|D| - J)/16）',
    mechanism: '到达间隔与时间戳间隔的偏差经 1/16 平滑累积，反映介质排队波动。',
    criterion: 'J ≥30ms 告警；时钟频率由时间戳增量/到达间隔中位数吸附到规范值。',
  },
  'ampdu-disabled': {
    spec: 'IEEE 802.11-2020 §10.25（A-MPDU 聚合）+ §9.7（Block Ack）',
    mechanism: '未走 A-MPDU 时每帧独占一次竞争与 ACK，小包场景空口开销成倍放大。',
    criterion: '同 STA-AP 对数据帧 ≥30 且聚合率 <20% 标记，锚定该流最短帧。',
  },
};

/**
 * 各类结论的已知误报风险。协议依据回答「凭什么判」，这张表回答「什么情况下会判错」——
 * 两者必须成对出现在结论卡与诊断报告里，否则工程师只能凭经验猜该不该信。
 * 用 Record<FrameStatus, string> 强制 37 类全覆盖，漏一类直接编译报错。
 */
export const FALSE_POSITIVE_RISK: Record<FrameStatus, string> = {
  // ---------- radio ----------
  'weak-signal': 'Radiotap 信号口径因驱动而异（部分网卡只报相对值）。本应用仅在 -128..0 dBm 区间取值，但天线增益校准偏差仍可能造成 5–10dB 误判；单帧低电平不足以判定覆盖问题。',
  'retry-bit': '重传位由发送端置位，抓包点若在 AP 侧看到的是 AP 自己的重传。弱覆盖边缘偶发置位属正常空口行为，需看同流重传率而非单帧。',
  'bad-fcs': '部分驱动在 Monitor/注入模式不填 Radiotap FCS-failed 位，可能整片置位；需与 weak-signal 交叉验证，单看 FCS 结论不稳。',
  'truncated': '这是抓包配置（snaplen 过小）造成的数据质量问题，与设备故障无关，不应计入网络健康评分。',
  'co-channel-contention': '只能统计本网卡抓到的邻区帧，是真实干扰的下界。抓包点位置偏、邻区未被捕获时会低估甚至漏报；反向地，隔壁办公室的 AP 被算进「本 AP 邻区」也可能放大结论。',
  'medium-saturated': '短窗口利用率会被单帧放大（本应用已做 1s 窗口兜底并标注 windowReliable）。抓包丢帧会低估真实占用，长期低速率背景流量也可能把利用率堆高而业务其实不受影响。',
  'ampdu-disabled': '终端省电、单包业务（MQTT 心跳、单次 HTTP）本就不聚合。只有在高包率小包业务上，「聚合关闭」才是空口开销问题。',

  // ---------- mgmt ----------
  'deauth': 'AP 重启、固件升级、负载均衡、漫游引导触发的主动踢出都是正常运维行为。单次 Deauth 不等于攻击，需看是否伴随反复关联失败或伪 AP 特征。',
  'sae-reject': '终端在 anti-clogging token 过期、瞬时干扰下会重试认证并短暂返回非零状态码。持续失败才是入网障碍，单次拒绝不能定性。',
  'assoc-fail': 'AP 满载（status 17）、终端主动放弃、休眠唤醒重试都会记录失败。失败后成功关联属正常重试流程。',
  'eapol-retry': '终端漫游、密钥轮换、AP 重下发都会自然产生多轮握手。只有 3s 内密集重复才指向丢包或 MIC 失败。',
  'gtk-rekey-fail': '组播流量本身稀疏（可能只有 ARP/mDNS），5s 内无下行恢复也可能是业务空闲，而非密钥切换失败。',
  'ps-poll-timeout': 'AP 可以通过 Beacon TIM 位直接下发缓存帧而不响应 PS-Poll。缺少紧随其后的下行帧不等于缓存异常。',
  'unknown-mgmt': '厂商私有 Action 帧、新规范扩展（802.11be/be 之后的子类型）会落入未知集合。这属于兼容性提示，不是故障证据。',
  'rogue-ap': '企业网多 AP 同 SSID、Mesh 回程、实验室克隆 BSSID 都会命中多项特征。本结论是线索而非定论，必须结合部署清单与物理位置确认；同 OUI 判定的前提是能读到真实 BSSID，随机化 MAC 会削弱该证据。',
  'malformed': '匿名化公开数据集会系统性触发（改写 MAC/SSID 后未同步 length tag）。这是数据质量提示，不代表设备异常，也不应计入故障率。',

  // ---------- transport ----------
  'retransmit': '发送端在同一 seq 上重发但载荷不同（探测段）、抓包点位于中间设备导致重复镜像，都会造成误判。单帧重传不足以判定丢包，需看同连接连续重传。',
  'dup-ack': '窗口更新、延迟 ACK、SACK 重传前的重复确认都会产生同号 ACK。只有连续 ≥3 个纯 ACK 才是丢包信号。',
  'fast-retransmit': '重复 ACK 可能来自窗口更新而非丢包。与 RTO 重传区分需要看后续是否真有小段重发。',
  'out-of-order': 'A-MPDU 重排与多路径会造成少量乱序，属正常现象。密集乱序才需要关注，单帧乱序不应报警。',
  'zero-window': '接收端窗口瞬时归零后又立即放大属正常背压（如应用层短暂 GC）。只有长期零窗口才指向终端处理能力瓶颈。',
  'window-update-stall': '应用读取慢但仍在读时，窗口会缓慢变化。判定需要足够时间跨度，短窗口内「不变」可能只是采样太密。',
  'rst': '服务端主动关闭（keep-alive 超时、权限拒绝、配置重载）也会发 RST。需结合端口、上下文与是否成对出现判断。',
  'fin-wait': '半关闭（shutdown(SHUT_WR)）是合法用法，单向 FIN 后仍有数据属协议允许。只有同方向重复 FIN 才算异常。',
  'keepalive': '45–75s 间隔的纯 ACK 也可能是应用层心跳（数据库连接池、MQTT）。需结合端口与业务语义判断。',
  'frag': '路径 MTU 发现失败、隧道封装（GRE/VXLAN/IPsec）会稳定产生分片，属设计行为而非故障。',
  'slow-resp': '请求/响应配对依赖 TCP 连接与方向推断，长连接流水线场景可能把上一请求的响应当成本次响应，造成虚假的「慢」。',
  'timeout': '终端休眠、用户静默、应用层长轮询都会造成 >5s 无包。需结合业务语义，不能一律判为链路闪断。',
  'no-response': '响应可能落在抓包点之外（单向抓包、AP 未抓到上行或终端未抓到下行），会系统性误报。判定前应确认抓包位置能同时看到两个方向。',
  'icmp-unreachable': '端口扫描、UDP 探测、服务未启动但主机在线都会产生 Port Unreachable，属预期响应而非网络故障。',

  // ---------- app ----------
  'tls-alert': '用户主动取消、证书轮换、服务端正常关闭（close_notify）都会产生 Alert。需看 Alert 描述码：close_notify 属正常。',
  'tls-handshake-fail': '抓包窗口截断可能只抓到 ClientHello；单向抓包会系统性误报。需确认窗口内确实没有 ServerHello。',
  'http-error': '4xx 可能是探测/扫描流量或预期内的鉴权失败（401 挑战）。需结合 URL、频次与是否集中在同一接口判断。',
  'dns-error': 'NXDOMAIN 对搜索域补全（`host.` → `host.corp.`）、CDN 探测是正常返回。批量、持续的失败才指向 DNS 配置或劫持。',
  'dhcp-nak': '终端跨网段漫游后旧租约续租被 NAK 属正常流程，随后会重新 DISCOVER 并成功。孤立的 NAK 不是故障。',
  'radius-reject': '口令错误测试、证书轮换期、账号锁定都会集中出现拒绝。需按账号/证书维度聚合，才能区分配置错误与攻击。',
  'amsdu-anomaly': '加密帧未解密时子帧长度不可见，把密文当子帧结构解析必然错。本应用只在明文或解出明文后判定，但仍可能因解密失败而漏报。',
  'rtp-loss': '抓包点自身丢帧、终端主动丢包（PLC/静音抑制）都会表现为序列号缺口。必须与空口重传率、抓包丢帧率交叉验证。',
  'rtp-jitter': 'RFC 3550 抖动是 1/16 平滑值，单次尖峰会被快速衰减。只有持续抖动才构成结论，单帧突增不应报警。',
};

/** 取某类结论的误报风险说明；理论上全覆盖，未登记时返回 undefined 由调用方降级 */
export function riskOf(type: FrameStatus): string | undefined {
  return FALSE_POSITIVE_RISK[type];
}

/** 取某类异常的协议依据；未登记时返回 undefined（调用方自行降级） */
export function basisOf(type: FrameStatus): ProtocolBasis | undefined {
  return PROTOCOL_BASIS[type];
}
