# 测试说明

本文说明测试分层、当前覆盖范围和如何新增用例。

## 1. 测试环境

```bash
pnpm test
```

- 框架：vitest 2.1.9
- 环境：Node（**不是 jsdom**）
- 配置：`vitest.config.ts`，`include: ['tests/**/*.test.ts']`
- 别名：`@` → `src`

**Node 环境意味着不能依赖浏览器 API**。`window`、`File`、`FileSystemFileHandle` 等需要自行 mock。

## 2. 测试分层

| 文件 | 用例数 | 覆盖范围 |
|---|---|---|
| `crypto.test.ts` | 20 | 密码学原语（SHA1/HMAC/PBKDF2/AES/CCMP） |
| `decrypt.test.ts` | 6 | 端到端解密链路 |
| `dissect.test.ts` | 12 | 协议树解码 |
| `engine.test.ts` | 38 | 演示场景回归 + 异常检测 |
| `export.test.ts` | 5 | 子 pcap 与 ZIP 导出 |
| `giant-pcap.test.ts` | 9 | 大文件流式扫描 |
| **合计** | **77** | |

## 3. 各层说明

### 3.1 密码学层 `crypto.test.ts`

用公开测试向量验证，不依赖项目自身实现：

| 算法 | 向量来源 |
|---|---|
| SHA1 | NIST 标准向量 |
| HMAC-SHA1 | RFC 2202 |
| PBKDF2-HMAC-SHA1 | RFC 6070 |
| AES-128 | FIPS-197 |
| CCMP | IEEE 802.11 附录 |

**这是最重要的一层**——密码学错了，上层全错，而且不会报错。

### 3.2 解密链路 `decrypt.test.ts`

验证从握手到明文的完整流程。

**已知盲区**：这组用例绕过 MIC 校验，直接 `derivePmk` / `derivePtk` 取 TK 解密。所以单测全绿**不能证明合成侧的 MIC 有效**。

浏览器端验收必须走完整的 `runKeys → verifyEapolMic` 链路，否则合成数据里的 MIC 错误会被掩盖。

### 3.3 协议解码 `dissect.test.ts`

构造最小合法报文，验证字段解析：

- LLC/SNAP → IPv4 → TCP 链路
- ARP 请求/响应
- DNS 查询
- TLS ClientHello 的 SNI 提取
- 畸形报文不抛错

### 3.4 场景回归 `engine.test.ts`

**这是覆盖最广的一组**。对 13 个演示场景逐个验证：

```ts
for (const sc of DEMO_SCENARIOS) {
  const { frames } = buildDemoPcap(sc.id);
  const anomalies = detectAnomalies(frames, flows, byIdx);
  for (const h of sc.highlights) {
    expect(anomalies.some((a) => a.type === h)).toBe(true);
  }
}
```

`highlights` 是场景声明的「应产出的异常类型」，测试校验声明的类型是否真的产出。这保证了演示场景不会因为检测逻辑改动而静默失效。

### 3.5 导出 `export.test.ts`

覆盖生产入口 `buildSubPcapFromSegments` 和 `ZipBuilder`：

- 单区间导出
- 多区间导出（含 base 偏移）
- ZIP 结构合法性
- CRC32 正确性

**注意**：早期测试覆盖的是 `buildSubPcap` / `buildZip`，但生产代码用的是 `buildSubPcapFromSegments` / `ZipBuilder`。测试和实现漂移导致测试全绿但生产链路有 bug。现已删除旧实现，测试直接覆盖生产入口。

### 3.6 大文件 `giant-pcap.test.ts`

用虚拟句柄模拟 GB 级文件，零磁盘占用：

```ts
const handle = makeGiantPcapHandle({ frames: 3_000_000 });
```

9 项用例覆盖：

1. 合成器自洽性（生成的字节能被自己解析）
2. 流式扫描帧数正确
3. 跨块帧完整性（不丢不重）
4. 截断处理
5. 取消信号
6. 帧数上限
7. pcapng 块跨块
8. 元数据正确性
9. 边界条件

## 4. 新增用例

### 4.1 新增演示场景

1. 在 `src/lib/demo-scenarios/` 新建文件，导出场景定义
2. 在 `demo-library.ts` 的 `DEMO_SCENARIOS` 注册，声明 `highlights`
3. `engine.test.ts` 会自动覆盖，无需改测试

### 4.2 新增异常类型

1. 按 `docs/development.md` 第 6 节的 7 步清单改代码
2. 在 `engine.test.ts` 加用例，构造能触发该异常的帧序列
3. 断言 `anomalies.some((a) => a.type === '新类型')`

### 4.3 新增协议解码

1. 在 `dissect.ts` 加解码分支
2. 在 `dissect.test.ts` 构造最小合法报文
3. 断言 `fields` 里包含预期字段
4. 加一个畸形报文用例，断言不抛错

## 5. 测试原则

- **测行为不测实现**：断言输出结果，不断言内部函数调用次数
- **用真实数据**：密码学用公开向量，协议用真实报文结构
- **覆盖生产入口**：测试调用的函数必须是生产代码实际调用的那个
- **畸形输入必测**：解析器、解码器都要验证畸形数据不崩溃
- **不追求覆盖率数字**：77 项用例覆盖了核心链路，但覆盖率不是目标

## 6. CI

`.github/workflows/ci.yml` 在 PR 和 push 到 main 时执行：

```yaml
- run: pnpm install --frozen-lockfile
- run: pnpm run typecheck
- run: pnpm test
- run: pnpm run build
```

四步全绿才能合并。
