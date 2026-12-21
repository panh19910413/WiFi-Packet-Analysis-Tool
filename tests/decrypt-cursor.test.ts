// ============ 流式分片解密游标回归 ============
// 复现审计指出的缺陷：某一批候选帧恰好全部解不开（缺 GTK / KeyID 不匹配）时，
// 旧实现按「本批新增 0 帧」判定结束，其后的可解帧再也不被扫描，大文件解密结果总是缺一块。
// 这里直接对 ccmpDecryptFramesAsync 的游标语义做断言。
import { describe, expect, it } from 'vitest';
import { analyzePcap, getFrameBytes } from '../src/lib/pcap-parser';
import { buildDemoPcap } from '../src/lib/demo-library';
import { extractHandshakes, makeFrameReader } from '../src/lib/eapol-extract';
import { cacheTemporalKey, clearTkCache, ccmpDecryptFramesAsync, type InstalledPair } from '../src/lib/ccmp-run';
import { derivePmk } from '../src/lib/wpa-crypto';
import type { PcapFrame } from '../src/types/pcap';

const PAIR_SRC = 'eapol-decrypt';

async function setup() {
  const buf = (await buildDemoPcap(PAIR_SRC))!;
  const sum = analyzePcap(buf, 'demo_eapol_decrypt.pcap', buf.byteLength);
  const hs = extractHandshakes(sum.frames as never, makeFrameReader(buf)).find((h) => h.complete)!;
  expect(hs, '演示场景缺少完整握手').toBeTruthy();
  // 每轮从干净的帧标记开始
  for (const f of sum.frames) {
    f.decrypted = false;
    f.decSummary = undefined;
  }
  const read = async (f: PcapFrame) => getFrameBytes(buf, f);
  const pairs: InstalledPair[] = [{ staMac: hs.staMac, apMac: hs.apMac, via: 'passphrase', micOk: true }];
  return { frames: sum.frames, hs, read, pairs };
}

describe('ccmpDecryptFramesAsync 分片游标', () => {
  it('候选帧全部解不开时 added=0，但游标仍推进到末尾', async () => {
    const { frames, hs, read, pairs } = await setup();
    clearTkCache();
    // 装错口令的 TK：候选帧存在但一帧都解不开
    cacheTemporalKey(hs.staMac, hs.apMac, derivePmk('wrongpass', 'DemoWiFi'), hs);
    const r = await ccmpDecryptFramesAsync(frames, read, pairs);
    expect(r.added).toBe(0);
    expect(r.countInBatch).toBeGreaterThan(0); // 确实扫到了候选帧
    expect(r.next).toBe(frames.length);        // 关键：游标必须走到末尾
  });

  it('从返回的 next 续跑：无候选时不再重复扫描', async () => {
    const { frames, hs, read, pairs } = await setup();
    clearTkCache();
    cacheTemporalKey(hs.staMac, hs.apMac, derivePmk('wrongpass', 'DemoWiFi'), hs);
    const first = await ccmpDecryptFramesAsync(frames, read, pairs);
    const second = await ccmpDecryptFramesAsync(frames, read, pairs, 0, first.next);
    expect(second.countInBatch).toBe(0);
    expect(second.next).toBe(frames.length);
  });

  it('换正确口令后同一批帧可解开（对应游标归零重扫）', async () => {
    const { frames, hs, read, pairs } = await setup();
    clearTkCache();
    cacheTemporalKey(hs.staMac, hs.apMac, derivePmk('testpass123', 'DemoWiFi'), hs);
    const r = await ccmpDecryptFramesAsync(frames, read, pairs);
    expect(r.added).toBeGreaterThan(0);
    expect(r.done).toBe(r.added);
    expect(r.next).toBe(frames.length);
  });
});
