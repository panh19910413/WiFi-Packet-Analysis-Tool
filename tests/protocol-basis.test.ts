// ============ 协议依据表完整性校验 ============
// 依据表是「结论可追溯」的承诺：漏一类就等于有一类异常在 UI 里没有出处。
// 这里用类型 + 运行时双重校验，新增 FrameStatus 时若忘记补依据会直接失败。
import { describe, expect, it } from 'vitest';
import { FRAME_STATUS_META, STATUS_GROUPS, type FrameStatus } from '@/types/pcap';
import { PROTOCOL_BASIS, basisOf } from '@/lib/protocol-basis';

const ALL = Object.keys(FRAME_STATUS_META) as FrameStatus[];

describe('协议依据表', () => {
  it('覆盖全部 FrameStatus，无遗漏', () => {
    const missing = ALL.filter((t) => !PROTOCOL_BASIS[t]);
    expect(missing).toEqual([]);
  });

  it('不包含已废弃的类型', () => {
    const extra = Object.keys(PROTOCOL_BASIS).filter((t) => !ALL.includes(t as FrameStatus));
    expect(extra).toEqual([]);
  });

  it('每条依据都写清规范条款、机制与判定口径', () => {
    for (const t of ALL) {
      const b = PROTOCOL_BASIS[t];
      expect(b.spec.length, `${t} 缺 spec`).toBeGreaterThan(8);
      expect(b.mechanism.length, `${t} 缺 mechanism`).toBeGreaterThan(8);
      expect(b.criterion.length, `${t} 缺 criterion`).toBeGreaterThan(8);
      // 条款号必须可定位：至少出现 § 或 RFC 编号
      expect(/§|RFC\s?\d+/.test(b.spec), `${t} 的 spec 无法定位条款：${b.spec}`).toBe(true);
    }
  });

  it('四层分组内的类型都有依据', () => {
    for (const [group, types] of Object.entries(STATUS_GROUPS)) {
      for (const t of types) {
        expect(PROTOCOL_BASIS[t], `${group} 的 ${t} 缺依据`).toBeDefined();
      }
    }
  });

  it('basisOf 对已登记类型返回同一条目', () => {
    expect(basisOf('rtp-jitter')?.spec).toContain('RFC 3550');
    expect(basisOf('retry-bit')?.spec).toContain('802.11');
  });
});
