// ============ 逐帧协议树解码器（对齐 Wireshark dissect 思路，纯 TS）============
import type { PcapFrame, DissectInfo } from '@/types/pcap';
import { parseRtp, rtpPayloadName, type RtpHeader } from './rtp';

const SNAP_HDRS = [24, 26, 30];

type Fields = Array<{ name: string; value: string }>;

const STR = (b: Uint8Array, s: number, e: number) => {
  let out = '';
  for (let i = s; i < e && i < b.length; i++) out += b[i] >= 32 && b[i] < 127 ? String.fromCharCode(b[i]) : '.';
  return out;
};

/** 从原始字节重建某帧的协议树；bytes 为该帧完整链路层数据 */
export function dissectFrame(f: PcapFrame, bytes: Uint8Array): DissectInfo {
  const layers: string[] = [];
  const fields: Fields = [];
  layers.push(`Frame ${f.index} · ${f.capturedLen}/${f.originalLen} bytes`);
  fields.push({ name: '时间戳', value: new Date(f.tsMs).toISOString().slice(11, 23) });
  if (f.signalDbmHint !== undefined) fields.push({ name: '信号强度', value: `${f.signalDbmHint} dBm` });
  if (f.noiseDbm) fields.push({ name: '噪声底', value: `${f.noiseDbm} dBm` });
  if (f.rateKbps) fields.push({ name: '空口速率', value: `${f.rateKbps.toFixed(0)} kbps` });
  if (f.mcsKnown) fields.push({ name: 'MCS 索引', value: String(f.mcsIndex) });
  if (f.channelFreqMHz) fields.push({ name: '中心频点', value: `${f.channelFreqMHz} MHz` });
  if (f.channel) fields.push({ name: '信道', value: String(f.channel) });
  if (f.fcsError) fields.push({ name: 'FCS 校验', value: '错误（Bad FCS）' });

  let p = 0;
  if (f.linktype === 127) {
    // Radiotap：跳过 it_len
    const itLen = bytes[2] | (bytes[3] << 8);
    if (itLen >= 8 && itLen <= bytes.length) { p = itLen; layers.unshift('Radio Packet'); }
  } else if (f.linktype === 147) {
    p = Math.min(144, bytes.length);
    layers.unshift('Prism Header');
  }

  if (f.fcType !== undefined) {
    dissect80211(f, bytes, p, layers, fields);
    // LLC/SNAP 后接 L2/L3（802.11 数据帧头长：toDS 无 addr4 = 24B，四地址 WDS = 30B）
    if (f.fcType === 2) {
      // LLC/SNAP 共 8B：DSAP/SSAP=0xAA 0xAA、Control=0x03、OUI 3B=0、EtherType 位于 +6..7，L3 从 +8 开始
      // hdr 候选相对 802.11 帧头起点 p（radiotap 已跳过），故需以 p 为基准偏移
      for (const hdr of SNAP_HDRS) {
        const o = p + hdr;
        if (bytes.length < o + 8) continue;
        if (bytes[o] !== 0xaa || bytes[o + 1] !== 0xaa || bytes[o + 2] !== 0x03) continue;
        const oui = (bytes[o + 3] << 16) | (bytes[o + 4] << 8) | bytes[o + 5];
        if (oui !== 0) continue;
        const et = (bytes[o + 6] << 8) | bytes[o + 7];
        layers.push('LLC/SNAP');
        dissectL3(f, bytes.subarray(o + 8), et, layers, fields);
        break;
      }
    }
  } else if (f.linktype === 1) {
    layers.push('Ethernet II');
    dissectL3(f, bytes.subarray(14), (bytes[12] << 8) | bytes[13], layers, fields);
  }
  return { layers, fields };
}

const SUBTYPE_MGMT = ['Association Req', 'Association Resp', 'Reassociation Req', 'Reassociation Resp', 'Probe Req', 'Probe Resp', 'Beamforming Report', 'ATIM', 'Disassociation', 'Action', 'Action No Ack'];
// 控制帧 subtype 从 4 起才有定义，数组下标按 st-4 对齐：
// 4=Beamforming Report Poll、8=BlockAckReq、10=PS-Poll、11=RTS、13=ACK、14=CF-End。
// 旧数组把 BlockAckReq 放在下标 0 却仍按 st-4 取值，subtype 10(PS-Poll) 会被解成 CF-End。
const SUBTYPE_CTRL = [
  'Beamforming Report Poll', 'VHT NDP Announcement', 'Control Frame Extension', 'Control Wrapper',
  'BlockAckReq', 'BlockAck', 'PS-Poll', 'RTS', 'CTS', 'ACK', 'CF-End',
];

function dissect80211(f: PcapFrame, d: Uint8Array, o: number, layers: string[], fields: Fields) {
  const fc = d[o] | (d[o + 1] << 8);
  const type = (fc >> 2) & 0x3;
  const st = (fc >> 4) & 0xf;
  const kind = type === 0 ? 'Management' : type === 1 ? 'Control' : 'Data';
  const sub = type === 0 ? SUBTYPE_MGMT[st] ?? `Sub ${st}` : type === 1 ? SUBTYPE_CTRL[st - 4] ?? `Ctrl ${st}` : st >= 8 ? 'QoS Data' : 'Data';
  layers.push(`IEEE 802.11 ${kind} · ${sub}`);
  fields.push({ name: 'Frame Control', value: `0x${fc.toString(16).padStart(4, '0')} (toDS=${!!(fc & 0x100)} fromDS=${!!(fc & 0x200)})` });
  fields.push({ name: 'Protected', value: f.encrypted ? '是（已加密）' : '否（明文）' });
  if (f.retry) fields.push({ name: 'Retry', value: '置位（空口重传帧）' });
  if (f.powerSave) fields.push({ name: 'Power Management', value: '省电模式' });
  fields.push({ name: 'Address1 (RA)', value: f.addr1 ?? '-' });
  fields.push({ name: 'Address2 (TA)', value: f.addr2 ?? '-' });
  if (f.addr3) fields.push({ name: 'Address3 (BSSID)', value: f.addr3 });
  if (f.addr4) fields.push({ name: 'Address4 (DS)', value: f.addr4 });
  if (f.ssid) fields.push({ name: 'SSID', value: f.ssid });
  if (f.statusReason !== undefined) {
    fields.push({ name: type === 0 && st === 1 ? 'Auth Status' : 'Reason Code', value: `${f.statusReason} (${REASON[f.statusReason] ?? '未知'})` });
  }
  if (f.actionCategory !== undefined) fields.push({ name: 'Action Category', value: ACTION_CAT[f.actionCategory] ?? String(f.actionCategory) });
  if (f.qosTid !== undefined) {
    fields.push({ name: 'QoS TID', value: `${f.qosTid}${f.qosTid === 6 ? '（语音 AC_VO）' : f.qosTid === 5 ? '（视频 AC_VI）' : ''}` });
    fields.push({ name: 'Ack Policy', value: ACK_POLICY[f.qosAckPolicy ?? 0] ?? String(f.qosAckPolicy) });
    if (f.qosAmsdu) fields.push({ name: 'A-MSDU', value: 'Present（本帧携带聚合子帧）' });
    if (f.qosTxopLimit) fields.push({ name: 'TXOP Limit', value: `${f.qosTxopLimit * 32} µs` });
    if (f.qosEosp) fields.push({ name: 'EOSP', value: '置位（服务期结束）' });
  }
  if (f.ampdu) fields.push({ name: 'A-MPDU', value: '聚合帧（Radiotap F_AGGREGATE）' });
  if (f.encrypted) fields.push({ name: 'CCMP IV/PN', value: `keyIdx ${f.keyId ?? 0} · 需密钥解密` });
}

const ACK_POLICY: Record<number, string> = { 0: 'Normal Ack', 1: 'No Ack', 2: 'No Explicit Ack', 3: 'Block Ack' };

const REASON: Record<number, string> = {
  1: '未指定原因', 2: '前认证失效', 3: 'Deauth 因 STA 离开', 4: 'DISASSOC 因 STA 离开',
  5: '关联丢失(重 assoc)', 6: 'class2 帧从非 auth STA', 7: 'class3 帧从非 assoc STA',
  8: '禁用 STA', 9: '强力解除(强制断连)', 10: '禁止跨域', 11: '反向方向不支持',
  12: 'STAs 过多(AP 容量满)', 13: '有限服务', 15: '广播 Deauth 来自伪 AP(攻击特征)',
  16: '组密钥更新超时', 17: '单播密钥更新超时', 18: 'IE 元素无效/不支持',
};
const ACTION_CAT: Record<number, string> = {
  0: 'Spectrum Management', 1: 'QoS', 2: 'DLS', 3: 'Block Ack', 4: 'Public',
  7: 'Protected EAP(PMF)', 8: 'RME', 9: 'FST', 10: 'HLW', 11: 'WNM', 12: 'TFM', 13: 'OCE', 17: 'DTV',
};

function dissectL3(f: PcapFrame, d: Uint8Array, et: number, layers: string[], fields: Fields) {
  if (et === 0x0800 && d.length >= 20) {
    const ihl = (d[0] & 0xf) * 4;
    layers.push('IPv4');
    fields.push({ name: 'IP 头长', value: `${ihl} B · TTL ${d[8]} · proto ${d[9]}` });
    fields.push({ name: '源地址', value: `${d[12]}.${d[13]}.${d[14]}.${d[15]}` });
    fields.push({ name: '目的地址', value: `${d[16]}.${d[17]}.${d[18]}.${d[19]}` });
    const ff = (d[6] << 8) | d[7];
    if (ff & 0x2000 || (ff & 0x1fff) * 8 > 0) fields.push({ name: '分片', value: `MF=${!!(ff & 0x2000)} offset=${(ff & 0x1fff) * 8}` });
    dissectL4(f, d.subarray(ihl), d[9], layers, fields);
  } else if (et === 0x86dd && d.length >= 40) {
    layers.push('IPv6');
    fields.push({ name: 'Next Header', value: String(d[6]) });
    dissectL4(f, d.subarray(40), d[6], layers, fields);
  } else if (et === 0x0806) {
    layers.push('ARP');
    fields.push({ name: '操作', value: d[6] === 1 ? `who-has ${ip(d, 14)}` : `reply ${ip(d, 14)} is ${mac(d, 8)}` });
    fields.push({ name: '发送方', value: `${mac(d, 8)} (${ip(d, 14)})` });
    fields.push({ name: '目标方', value: ip(d, 24) });
  } else if (et === 0x888e) {
    layers.push('EAPOL (WPA Key)');
    dissectEapol(d, layers, fields);
  } else if (et) {
    layers.push(`Ethertype 0x${et.toString(16)}`);
  }
}

const ip = (b: Uint8Array, o: number) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
const mac = (b: Uint8Array, o: number) => Array.from(b.slice(o, o + 6), (x) => x.toString(16).padStart(2, '0')).join(':').toUpperCase();

function dissectEapol(d: Uint8Array, layers: string[], fields: Fields) {
  if (d.length < 95) return;
  const ver = d[1], len = (d[2] << 8) | d[3];
  const descType = d[7];
  const ki = (d[8] << 8) | d[9];
  fields.push({ name: 'EAPOL', value: `ver ${ver} len ${len} · 描述符类型 ${descType === 2 ? 'RSN(WPA2)' : descType}` });
  fields.push({ name: 'Key Info', value: `0x${ki.toString(16)} Install=${!!(ki & 0x0040)} ACK=${!!(ki & 0x0080)} MIC=${!!(ki & 0x0100)}` });
  const anonce = STR(d, 51, 83), rep = STR(d, 83, 85);
  fields.push({ name: 'Replay', value: rep.trim() || String((d[83] << 8) | d[84]) });
  void anonce;
  if (d.length >= 124) fields.push({ name: 'Key Data 长度', value: `${(d[118] << 8) | d[119]} B` });
}

function dissectL4(f: PcapFrame, d: Uint8Array, proto: number, layers: string[], fields: Fields) {
  if (proto === 6 && d.length >= 20) {
    const sp = (d[0] << 8) | d[1], dp = (d[2] << 8) | d[3];
    const flags = d[13], doff = ((d[12] >> 4) & 0xf) * 4;
    layers.push('TCP');
    fields.push({ name: '端口', value: `${sp} → ${dp}` });
    fields.push({ name: 'Seq/Ack', value: `${(d[4] << 24) | (d[5] << 16) | (d[6] << 8) | d[7]} / ${(d[8] << 24) | (d[9] << 16) | (d[10] << 8) | d[11]}` });
    fields.push({ name: 'Flags', value: `${['FIN', 'SYN', 'RST', 'PSH', 'ACK'].filter((_, i) => flags & (1 << i)).join('+') || '-'}` });
    fields.push({ name: 'Window', value: String((d[14] << 8) | d[15]) });
    dissectApp(f, d.subarray(doff), dp, sp, layers, fields);
  } else if (proto === 17 && d.length >= 8) {
    const sp = (d[0] << 8) | d[1], dp = (d[2] << 8) | d[3];
    layers.push('UDP');
    fields.push({ name: '端口', value: `${sp} → ${dp} · len ${(d[4] << 8) | d[5]}` });
    dissectApp(f, d.subarray(8), dp, sp, layers, fields);
  } else if (proto === 1) {
    layers.push('ICMP');
    fields.push({ name: '类型', value: `${d[0]} code ${d[1]}${d[0] === 3 ? '（不可达）' : d[0] === 11 ? '（超时）' : ''}` });
  }
}

function dissectApp(_f: PcapFrame, p: Uint8Array, dp: number, sp: number, layers: string[], fields: Fields) {
  if (!p.length) return;
  if (dp === 53 || sp === 53) return dissectDns(p, layers, fields);
  if (dp === 67 || dp === 68 || sp === 67 || sp === 68) return dissectDhcp(p, layers, fields);
  if (dp === 1812 || dp === 1813 || sp === 1812) return dissectRadius(p, layers, fields);
  if (dp === 1883 || dp === 8883) return dissectMqtt(p, layers, fields);
  if (dp === 80 || dp === 8080 || /^(GET|POST|PUT|HEAD|DELETE|HTTP\/)/.test(STR(p, 0, 8))) return dissectHttp(p, layers, fields);
  if ((p[0] === 0x16 || p[0] === 0x17 || p[0] === 0x15) && p[1] === 0x03) return dissectTls(p, layers, fields);
  // RTP：放在最后，避免抢占已知端口的解析；version=2 且头部结构自洽才认
  const rtp = parseRtp(p);
  if (rtp) return dissectRtp(rtp, p, layers, fields);
}

function dissectRtp(r: RtpHeader, p: Uint8Array, layers: string[], fields: Fields) {
  layers.push(`RTP · ${rtpPayloadName(r.payloadType)}`);
  fields.push({ name: 'SSRC', value: `0x${r.ssrc.toString(16).padStart(8, '0')}` });
  fields.push({ name: '序列号', value: String(r.seq) });
  fields.push({ name: '时间戳', value: String(r.timestamp) });
  fields.push({ name: '载荷类型', value: `${r.payloadType}（${rtpPayloadName(r.payloadType)}）` });
  if (r.marker) fields.push({ name: 'Marker', value: '置位（帧边界/会话起始）' });
  if (r.csrcCount) fields.push({ name: 'CSRC', value: `${r.csrcCount} 个` });
  if (r.extension) fields.push({ name: '扩展头', value: '存在' });
  fields.push({ name: '载荷长度', value: `${Math.max(0, p.length - r.headerLen)} B` });
}

function dissectDns(p: Uint8Array, layers: string[], fields: Fields) {
  if (p.length < 12) return;
  layers.push('DNS');
  const flags = (p[2] << 8) | p[3];
  const rcode = flags & 0xf;
  fields.push({ name: '报文', value: `${flags & 0x8000 ? '响应' : '查询'} · QDCOUNT ${(p[4] << 8) | p[5]} · RCODE ${rcode}${rcode === 3 ? '(NXDOMAIN)' : rcode === 2 ? '(SERVFAIL)' : ''}` });
  fields.push({ name: 'Flags', value: `${flags & 0x8000 ? 'response' : 'query'} · AA=${!!(flags & 0x0400)} RD=${!!(flags & 0x0100)}` });
  fields.push({ name: 'TxID', value: String((p[0] << 8) | p[1]) });
  let o = 12, labels: string[] = [];
  while (o < p.length && p[o] !== 0 && labels.length < 8) {
    const l = p[o];
    if (l > 63 || o + 1 + l > p.length) break;
    labels.push(STR(p, o + 1, o + 1 + l));
    o += 1 + l;
  }
  if (labels.length) fields.push({ name: '域名', value: labels.join('.') });
}

function dissectDhcp(p: Uint8Array, layers: string[], fields: Fields) {
  if (p.length < 240) return;
  layers.push('DHCP');
  const msg = DHCP_MSG[p[242]] ?? `类型${p[242]}`; // Message Type option (code 53) 位于 options 起始 p[240..243]
  fields.push({ name: '消息', value: `${p[0] === 1 ? 'BOOTREQUEST' : 'BOOTREPLY'} · ${msg}` });
  fields.push({ name: 'CHADDR', value: mac(p, 28) });
  if (p[242] === 5 || p[242] === 3) fields.push({ name: 'yiaddr(分配IP)', value: ip(p, 16) });
  // options
  let o = 240;
  while (o < p.length - 1) {
    const code = p[o];
    if (code === 255) break;
    const len = p[o + 1];
    if (code === 1) fields.push({ name: '子网掩码', value: ip(p, o + 2) });
    if (code === 3) fields.push({ name: '默认网关', value: ip(p, o + 2) });
    if (code === 6) fields.push({ name: 'DNS', value: ip(p, o + 2) });
    if (code === 51) fields.push({ name: '租期', value: `${((p[o + 2] << 24) | (p[o + 3] << 16) | (p[o + 4] << 8) | p[o + 5])}s` });
    o += 2 + len;
  }
}
const DHCP_MSG: Record<number, string> = { 1: 'DISCOVER', 2: 'OFFER', 3: 'REQUEST', 4: 'DECLINE', 5: 'ACK', 6: 'NAK', 7: 'RELEASE', 8: 'INFORM' };

function dissectTls(p: Uint8Array, layers: string[], fields: Fields) {
  layers.push('TLS Record');
  const ver = p[2];
  fields.push({ name: '记录', value: `${p[0] === 0x16 ? 'Handshake' : p[0] === 0x15 ? 'Alert!' : p[0] === 0x17 ? 'AppData' : 'ChangeCipher'} · TLS 1.${Math.max(0, ver - 3)}` });
  if (p[0] === 0x15 && p.length >= 7) fields.push({ name: 'Alert', value: `level ${p[5]} desc ${p[6]}（${ALERT_DESC[p[6]] ?? '未知'}）` });
  if (p[0] === 0x16 && p.length > 13) {
    const hs = p[5];
    fields.push({ name: '握手', value: HS_TYPE[hs] ?? `msg ${hs}` });
    if (hs === 2) {
      const v = (p[9] << 8) | p[10];
      fields.push({ name: 'ServerVersion', value: `0x${v.toString(16)}（${v === 0x0303 ? 'TLS1.2' : v === 0x0304 ? 'TLS1.3' : v <= 0x0301 ? '降级到旧版本!' : '其他'}）` });
    }
    if (hs === 1) {
      // ClientHello：扫 SNI
      const sni = findSni(p);
      if (sni) fields.push({ name: 'SNI 目标', value: sni });
    }
  }
}
const HS_TYPE: Record<number, string> = { 1: 'ClientHello', 2: 'ServerHello', 4: 'NewSessionTicket', 8: 'EncryptedExtensions', 11: 'Certificate', 15: 'Finished' };
const ALERT_DESC: Record<number, string> = { 10: '意外消息', 20: '坏记录MAC', 40: '握手失败', 42: '拒绝证书', 46: '不支持的协议版本', 48: '未知CA', 70: '协议错误', 80: '内部错误' };

function findSni(p: Uint8Array): string | undefined {
  // 简化：在 extension 区找 0x0000 + SNI 结构
  for (let o = 43; o < p.length - 9; o++) {
    if (p[o] === 0x00 && p[o + 1] === 0x00 && p[o + 2] === 0x00) {
      const hostLen = (p[o + 7] << 8) | p[o + 8];
      // hostLen 需落在可读窗口内，否则跳过继续扫描（防越界读与误命中填充零）
      if (hostLen > 2 && hostLen < 64 && o + 9 + hostLen <= p.length) {
        const host = STR(p, o + 9, o + 9 + hostLen);
        // SNI 域名可打印且无 NUL/控制字符才算命中，避免把随机填充误判为域名
        if (/^[\x20-\x7e]+$/.test(host)) {
          return host;
        }
      }
    }
  }
  return undefined;
}

function dissectHttp(p: Uint8Array, layers: string[], fields: Fields) {
  const head = STR(p, 0, Math.min(p.length, 512));
  const first = head.split('\r\n')[0];
  if (/^HTTP\//.test(first)) {
    layers.push('HTTP Response');
    const m = first.match(/^HTTP\/(\d\.\d)\s+(\d{3})/);
    if (m) fields.push({ name: '状态', value: `${m[2]}${STATUS_TXT[m[2]] ?? ''} · HTTP/${m[1]}` });
  } else {
    layers.push('HTTP Request');
    fields.push({ name: '请求行', value: first.slice(0, 120) });
  }
  const host = head.match(/\r\nHost:\s*([^\r]+)/i);
  if (host) fields.push({ name: 'Host', value: host[1] });
  const ua = head.match(/\r\nUser-Agent:\s*([^\r]+)/i);
  if (ua) fields.push({ name: 'User-Agent', value: ua[1].slice(0, 80) });
}
const STATUS_TXT: Record<string, string> = { '400': ' 请求错误', '401': ' 未授权', '403': ' 禁止访问', '404': ' 未找到', '500': ' 服务器错误', '502': ' 网关错误', '503': ' 服务不可用' };

function dissectRadius(p: Uint8Array, layers: string[], fields: Fields) {
  if (p.length < 20) return;
  layers.push('RADIUS');
  fields.push({ name: 'Code', value: `${p[0]}（${RADIUS_CODE[p[0]] ?? '未知'}）· Identifier ${p[1]}` });
  let o = 20;
  while (o + 2 <= p.length) {
    const t = p[o], l = p[o + 1];
    if (l < 2 || o + l > p.length) break;
    if (t === 1) fields.push({ name: 'User-Name', value: STR(p, o + 2, o + l) });
    if (t === 2) fields.push({ name: 'User-Password', value: '••••••（已隐藏）' });
    if (t === 6) fields.push({ name: 'NAS-IP', value: ip(p, o + 2) });
    if (t === 31) fields.push({ name: 'Calling-Station-ID', value: STR(p, o + 2, o + l) });
    o += l;
  }
}
const RADIUS_CODE: Record<number, string> = { 1: 'Access-Request', 2: 'Access-Accept', 3: 'Access-Reject', 4: 'Accounting-Request', 5: 'Accounting-Response', 11: 'Access-Challenge', 13: 'EAP-Message' };

function dissectMqtt(p: Uint8Array, layers: string[], fields: Fields) {
  if (p.length < 2) return;
  const type = (p[0] >> 4) & 0xf;
  layers.push('MQTT');
  fields.push({ name: '报文类型', value: MQTT_TYPE[type] ?? `type ${type}` });
  if (type === 3 && p.length > 6) {
    const tl = (p[4] << 8) | p[5];
    fields.push({ name: 'Topic', value: STR(p, 6, Math.min(p.length, 6 + tl)) });
    fields.push({ name: 'Payload', value: STR(p, 6 + tl, Math.min(p.length, 6 + tl + 64)) });
  }
}
const MQTT_TYPE: Record<number, string> = { 1: 'CONNECT', 2: 'CONNACK', 3: 'PUBLISH', 4: 'PUBACK', 8: 'SUBSCRIBE', 9: 'SUBACK', 12: 'PINGREQ', 14: 'DISCONNECT' };

/** 已解码协议树的帧队列（按解码顺序），用于 LRU 淘汰，防止超大抓包常驻内存膨胀 */
const dissectedQueue: PcapFrame[] = [];
const DISSECT_MAX = 4000;

/** 批量填充：对关心的帧建协议树（懒执行，UI 展开时才调用） */
export function ensureDissect(f: PcapFrame, readBytes: (f: PcapFrame) => Uint8Array | null): DissectInfo | null {
  if (f.dissect) return f.dissect;
  const b = readBytes(f);
  if (!b) return null;
  f.dissect = dissectFrame(f, b);
  dissectedQueue.push(f);
  if (dissectedQueue.length > DISSECT_MAX) {
    // 淘汰最旧一半，避免逐条 shift 抖动；保留最近使用的部分
    const drop = dissectedQueue.splice(0, Math.floor(DISSECT_MAX / 2));
    for (const old of drop) if (old !== f) old.dissect = undefined;
  }
  return f.dissect;
}

