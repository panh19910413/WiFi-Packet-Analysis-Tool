import { describe, it, expect } from 'vitest';
import { decodeSsid, ssidLabel } from '@/lib/ssid';

const enc = (s: string, e = 'utf-8') => new TextEncoder().encode(s);

describe('SSID 解码：隐藏网络与编码回退', () => {
  it('长度 0 判隐藏网络', () => {
    expect(decodeSsid(new Uint8Array(0))).toEqual({ hidden: true });
  });

  it('全 0x00 填充（实测 17 个 0x00）判隐藏网络，不再解出一串方块', () => {
    const d = decodeSsid(new Uint8Array(17));
    expect(d.hidden).toBe(true);
    expect(d.ssid).toBeUndefined();
  });

  it('中文 SSID 按 UTF-8 正常解出', () => {
    expect(decodeSsid(enc('会议室-5G')).ssid).toBe('会议室-5G');
  });

  it('GBK 编码的中文 SSID 走 GB18030 回退解出（不再显示为方块）', () => {
    // '中文' 的 GBK 字节：D6 D0 CE C4
    const gbk = new Uint8Array([0xd6, 0xd0, 0xce, 0xc4]);
    expect(decodeSsid(gbk)).toEqual({ ssid: '中文', hidden: false });
  });

  it('拉丁/ASCII SSID 原样保留，尾部 NUL 填充被裁掉', () => {
    expect(decodeSsid(new Uint8Array([0x41, 0x42, 0x00, 0x00]))).toEqual({ ssid: 'AB', hidden: false });
  });

  it('纯二进制 SSID 转义显示，不渲染成方块', () => {
    const d = decodeSsid(new Uint8Array([0x01, 0x02, 0xfe]));
    expect(d.hidden).toBe(false);
    expect(d.ssid).toBe('\\x01\\x02\\xfe');
  });

  it('展示文案统一口径', () => {
    expect(ssidLabel(undefined, true)).toBe('隐藏 SSID');
    expect(ssidLabel(undefined, false)).toBe('未知 SSID');
    expect(ssidLabel('Lab', true)).toBe('Lab');
  });
});
