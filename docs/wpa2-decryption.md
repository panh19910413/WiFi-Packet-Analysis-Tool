# WPA2 解密实现

本文说明从抓包中的四次握手到数据帧明文的完整密码学链路，以及纯 TypeScript 实现的取舍。

## 1. 为什么手写密码学

浏览器有 Web Crypto API，但它**不提供** WPA2 需要的两个关键原语：

- **PBKDF2-HMAC-SHA1**：Web Crypto 支持 PBKDF2，但只支持 SHA-256/384/512，不支持 SHA1。而 WPA2-PSK 规范固定用 SHA1。
- **AES-128-CBC-MAC**：CCMP 的 MIC 计算需要 CBC-MAC 模式，Web Crypto 的 AES-CBC 是带 PKCS#7 填充的加密模式，不能直接用于 MAC。

所以 `wpa-crypto.ts` 手写了 SHA1、HMAC-SHA1、PBKDF2、PRF-X、AES-128 ECB/CTR、CBC-MAC。全部是标准算法，有公开测试向量可验证。

## 2. 密码学链路

```
SSID + Passphrase
      ↓ PBKDF2-HMAC-SHA1(4096 轮, 256 bit)
     PMK (32 字节)
      ↓ PRF-X(PMK, "Pairwise key expansion", Min(AP,STA) || Max(AP,STA) || Min(ANonce,SNonce) || Max(ANonce,SNonce))
     PTK (48 字节)
      ├─ KCK (16 字节) → EAPOL MIC 校验
      ├─ KEK (16 字节) → 解密 Key Data（GTK）
      └─ TK  (16 字节) → CCMP 数据帧解密
```

### 2.1 PMK 推导

```ts
PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)
```

- `passphrase`：8–63 字符的 ASCII 口令
- `ssid`：网络名，作为 salt
- 迭代 4096 轮，输出 32 字节

**注意**：SSID 必须与实际网络完全一致（含大小写和空格），否则推导出的 PMK 是错的，MIC 校验会失败。

### 2.2 PTK 推导

PRF-X 的输入拼接顺序有严格规定：

```
Min(AP_MAC, STA_MAC) || Max(AP_MAC, STA_MAC) ||
Min(ANonce, SNonce)  || Max(ANonce, SNonce)
```

**必须按字节序比较取 min/max**，不是按字符串。写反了会导致 PTK 错误，但不会报错——只是 MIC 校验失败，很难排查。

### 2.3 MIC 校验

用 KCK 对 EAPOL 帧计算 HMAC-MD5，与帧中携带的 MIC 比对：

```ts
const mic = hmacMd5(kck, eapolFrameWithMicZeroed).slice(0, 16);
```

**关键细节**：计算前必须把 MIC 字段清零。EAPOL 帧里的 MIC 占位区是 16 字节，计算时要用全 0 填充，否则输入被真实 MIC 污染，算出来的值永远对不上。

```ts
// 计算 MIC 前必须先清零占位区
buf.fill(0, descStart + 80, descStart + 96);
const mic = eapolMicFn(kck, buf);
```

这是本项目踩过的最深的坑之一——合成侧和校验侧如果清零口径不一致，两侧 MIC 永远对不上。

## 3. 四次握手提取

`eapol-extract.ts` 从帧流中识别 EAPOL-Key 帧并配对：

| 消息 | 特征 | 携带 |
|---|---|---|
| Msg1 | AP → STA，ACK=1，MIC=0，Install=0 | ANonce |
| Msg2 | STA → AP，MIC=1，Secure=0 | SNonce + MIC |
| Msg3 | AP → STA，MIC=1，Install=1，ACK=1 | 加密的 GTK |
| Msg4 | STA → AP，MIC=1，Secure=1 | 确认 |

配对逻辑：按 `(staMac, apMac)` 分组，在时间窗口内按消息序号配对。抓到 Msg1+Msg2 即可推导 PTK 并校验 MIC；Msg3 用于提取 GTK 解密组播。

### 3.1 EAPOL 帧定位

EAPOL 帧在 802.11 数据帧里的偏移：

```
802.11 帧头(24/26/30) → LLC/SNAP(8) → EAPOL
```

SNAP 头里 EtherType = 0x888E 标识 EAPOL。`findEapolOff` 返回 SNAP 起点（`hdr + 8`），不是 EtherType 位置。

**注意**：EtherType 在 `d[hdr+6..7]`，不是 `d[hdr+8..9]`。这个 off-by-2 曾导致 EAPOL 提取全部失败。

### 3.2 PMKID 计算

PMKID 可用于离线校验口令，无需完整握手：

```
PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AP_MAC || STA_MAC)
```

本项目在 Msg1 里提取 PMKID 并展示，方便用户判断口令是否正确。

## 4. CCMP 解密

### 4.1 CCMP 帧结构

```
802.11 帧头
  ↓
CCMP Header (8 字节)
  PN0(1) PN1(1) Rsvd(1) KeyID(1) PN2(1) PN3(1) PN4(1) PN5(1)
  ↓
加密数据 (AES-CTR)
  ↓
MIC (8 字节, CBC-MAC)
```

### 4.2 解密步骤

1. **构造 AAD**（Additional Authentication Data）：从 802.11 帧头提取，FC 字段的 Protected 位清零，地址字段按方向取 A1/A2/A3。
2. **构造 Nonce**：`Priority(1) || A2(6) || PN(6)`，共 13 字节。
3. **AES-CTR 解密**：用 TK 和 Nonce 解密 payload。
4. **CBC-MAC 校验**：计算 MIC 并与帧尾 8 字节比对。

### 4.3 方向与 A2 地址

CCMP 的 Nonce 需要 A2（发送方地址），取决于帧方向：

```ts
const taMac = f.dir === 'ul' ? f.staMac : f.dir === 'dl' ? f.apMac : undefined;
if (!taMac) return false;  // 方向未知，跳过而非抛错
```

**方向未知时跳过而非抛错**。早期实现抛错会中断整批解密，导致一个畸形帧让后面几千帧都解不出来。

### 4.4 TK 缓存

PTK 推导代价高（PBKDF2 4096 轮），同一 STA-AP 对的帧共用同一个 TK。`ccmp-run.ts` 用 Map 缓存：

```ts
cacheTemporalKey(staMac, apMac, tk);
```

**缓存失效时机**：重新解密或换密钥时必须 `clearTkCache()`，否则 UI 会显示陈旧明文。

## 5. 解密管线

### 5.1 内存模式

```
extractHandshakes(frames)
  → derivePmk(ssid, passphrase)
  → derivePtk(pmk, apMac, staMac, anonce, snonce)
  → verifyEapolMic(ptk.kck, eapolFrame, mic)
  → cacheTemporalKey(staMac, apMac, ptk.tk)
  → ccmpDecryptFrames(frames, installed)
```

### 5.2 流式模式

```
extractHandshakesAsync(frames, readBytes)
  → MERGE_HANDSHAKES
  → 重放 ADD_KEY（触发 runKeysStream）
  → APPLY_KEYS_STREAM
  → DECRYPT_CONTINUE（每拍 1200 帧）
  → ccmpDecryptFramesAsync
  → MERGE_DECRYPTED
```

分片解密是为了不阻塞主线程。每拍解 1200 帧后让出，UI 保持响应。

## 6. 测试策略

`tests/crypto.test.ts` 用公开测试向量验证密码学原语：

- SHA1：NIST 标准向量
- HMAC-SHA1：RFC 2202 向量
- PBKDF2：RFC 6070 向量
- AES-128：FIPS-197 向量

`tests/decrypt.test.ts` 验证端到端解密，但**绕过 MIC 校验**（直接 `derivePmk` / `derivePtk` 取 TK 解密）。

**这是一个已知的测试盲区**：单测全绿不能证明合成侧的 MIC 有效。浏览器端验收必须走完整的 `runKeys → verifyEapolMic` 链路，否则合成数据里的 MIC 错误会被掩盖。

## 7. 能力边界

| 能力 | 支持 | 说明 |
|---|---|---|
| WPA2-PSK 解密 | ✅ | 需要 SSID + 口令 |
| WPA2-PMK 解密 | ✅ | 直接提供 32 字节 PMK hex |
| WPA3-SAE 解密 | ❌ | SAE 握手无法用口令离线推导 |
| WPA-Enterprise | ❌ | 需要 RADIUS 侧密钥 |
| TKIP 解密 | ❌ | 仅识别，不解密 |
| GTK 组播解密 | ⚠️ | 提取 GTK 但未实现组播解密 |

WPA3 只做异常检测（`sae-reject`），不做解密。这是协议本身的限制，不是实现缺失。
