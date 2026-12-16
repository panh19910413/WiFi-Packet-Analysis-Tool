# UI 设计与交互

本文说明三视图工作台的布局逻辑、交互协议和视觉规范。

## 1. 产品定位

PACKETSCOPE 是**桌面端优先**的本地分析工具，不是消费级应用。用户是网络工程师，需要在一屏内看到尽可能多的信息，且能快速在「流 → 异常 → 帧」之间跳转。

因此设计原则是：

- **信息密度优先**，不做大留白
- **三栏并置**，避免页面跳转丢失上下文
- **等宽字体展示 MAC/IP/hex**，便于逐字符比对
- **深色主题为默认**，长时间盯屏不刺眼

## 2. 布局结构

```
┌──────────────────────────────────────────────────────────────┐
│ 顶栏：Logo + 文件信息 + 帧数 + 异常数 + 解密进度              │
├──────────────────────────────────────────────────────────────┤
│ 解析诊断条（仅当有跳过帧/错误/警告时出现）                     │
├────────────┬──────────────────────────┬──────────────────────┤
│            │  视图切换 Tab             │                      │
│  流列表     │  异常事件 / 时序分布       │   上下文检查器        │
│  300px     │  AP 利用率 / 解密明文      │   420px              │
│            │                          │                      │
│  ────────  │  ┌────────────────────┐  │  ┌────────────────┐  │
│  密钥面板   │  │  主内容区           │  │  │ 结论卡          │  │
│            │  │                    │  │  ├────────────────┤  │
│            │  └────────────────────┘  │  │ 协议树          │  │
│            │  ┌────────────────────┐  │  ├────────────────┤  │
│            │  │  批量导出条         │  │  │ 上下文帧窗口    │  │
│            │  └────────────────────┘  │  └────────────────┘  │
└────────────┴──────────────────────────┴──────────────────────┘
```

三栏宽度：`300px | minmax(0,1fr) | 420px`。中栏用 `minmax(0,1fr)` 而非 `1fr`，防止内容撑破网格。

窄屏（< 1280px）降级为单栏纵向滚动，三栏依次堆叠。

## 3. 四个中心视图

中栏通过 Tab 切换四个视图，URL 参数 `?view=` 同步：

| 视图 | 组件 | 用途 |
|---|---|---|
| 异常事件 | `AnomalyTable` + `BatchExportBar` | 主视图，按严重度列出异常点 |
| 时序分布 | `TimeSequenceView` | 时间轴上展示帧密度和异常分布 |
| AP 资源利用率 | `ApUtilizationPanel` | 空口占用、重试率、公平性、干扰 |
| 解密明文 | `DecryptedViewer` | 解密成功的帧明文预览 |

## 4. 交互协议

### 4.1 选中态传递

三个选中维度，互斥关系明确：

| 状态 | 来源 | 影响 |
|---|---|---|
| `selectedFlowId` | 点击流卡片 | 过滤异常表为该流 |
| `selectedAnomalyId` | 点击异常行 | 检查器展示该异常详情 |
| `selectedFrameIndex` | 点击上下文帧行 | 高亮该帧 |

**互斥规则**：选中异常时清空 `selectedFrameIndex`（`SELECT_ANOMALY` 分支），避免高亮残留。

### 4.2 URL 状态同步

```ts
// view / sel / filter 变化时静默写回查询串
window.history.replaceState(null, '', `${pathname}?${q}`);
```

用 `replaceState` 而非 `pushState`，避免污染浏览器历史。用户复制地址即可还原现场，便于团队协作排查。

### 4.3 验收辅助参数

| 参数 | 作用 |
|---|---|
| `?autoDemo=1` | 自动载入演示抓包 |
| `?demo=<场景id>` | 载入指定演示场景 |
| `?sel=<异常ID>` | 自动选中该异常点 |
| `?view=<视图>` | 指定初始视图 |
| `?ssid=&pass=` | 自动应用解密口令 |

这些参数仅供截图验收和问题复现，不影响正常使用。

## 5. 关键组件

### 5.1 VirtualList

固定行高虚拟滚动。**契约**：`itemHeight` 必须与 CSS 实际高度完全一致，否则滚动定位错位。

```tsx
<VirtualList items={shown} itemHeight={132} overscan={4} renderItem={...} />
```

各消费点的行高：

| 组件 | itemHeight |
|---|---|
| `FlowList` | 132 |
| `DecryptedViewer` | 38 |
| `AnomalyTable` | 由表格行高决定 |

### 5.2 FlowList

流卡片列表，带搜索过滤：

```tsx
const shown = useMemo(() => {
  const kw = q.trim().toLowerCase();
  if (!kw) return flows;
  return flows.filter((f) =>
    (f.ssid ?? '').toLowerCase().includes(kw) ||
    f.staMac.toLowerCase().includes(kw) ||
    f.apMac.toLowerCase().includes(kw) ||
    (f.dominantService ?? '').toLowerCase().includes(kw));
}, [flows, q]);
```

搜索覆盖 SSID、STA MAC、AP MAC、主导服务四个维度。

### 5.3 AnomalyTable

异常点表格，支持键盘导航：

- `↑` / `↓` 切换选中行
- `Enter` 展开详情
- **输入框内不劫持方向键**：

```ts
const inInput = !!t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
if (inInput) return;  // 保留原生光标移动
```

### 5.4 ContextInspector

右侧检查器，三段式：

1. **结论卡**：异常类型、严重度、结论、证据
2. **协议树**：懒解码的 `DissectInfo`，可折叠
3. **上下文帧窗口**：异常点前后若干帧，点击行高亮

上下文帧行点击：

```tsx
<tr onClick={() => dispatch({ type: 'SELECT_FRAME', index: f.index })}
    className={`cursor-pointer ... ${rowClass(f, anomaly.frameIndex)}`}>
```

### 5.5 BatchExportBar

按 `STATUS_GROUPS` 四层过滤后批量导出小 pcap ZIP：

- 每 16 个异常点让出主线程并更新进度
- 支持取消
- 上下文帧用二分定位（帧按 index 升序）

```ts
function contextFrames(frames: PcapFrame[], a: AnomalyPoint): PcapFrame[] {
  let lo = 0, hi = frames.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (frames[mid].index < a.contextStart) lo = mid + 1; else hi = mid;
  }
  // 从 lo 开始收集到 contextEnd
}
```

### 5.6 KeyPanel

密钥输入面板：

- 支持 passphrase 和 PMK 两种输入
- 握手列表最多展示 4 组，超出显示「另有 N 组未展开」
- 口令应用后展示 MIC 校验结果

## 6. 视觉规范

### 6.1 色彩

| 用途 | Token | 说明 |
|---|---|---|
| 背景 | `bg-background` | 深色底 |
| 卡片 | `bg-card` | 略亮于背景 |
| 侧栏 | `bg-sidebar` | 顶栏和左栏 |
| 主色 | `text-primary` | 品牌绿 |
| 边框 | `border-border` | 低对比分隔 |

异常状态色由 `FRAME_STATUS_META` 提供，每类异常有独立的前景色和半透明背景：

```ts
'deauth': { label: 'Deauth', color: '#ff5c5c', bg: 'rgba(255,92,92,.2)' }
```

### 6.2 字体

| 用途 | 类名 | 说明 |
|---|---|---|
| 正文 | 默认 | 系统无衬线 |
| MAC/IP/hex | `font-hex` | 等宽，便于逐字符比对 |
| 标签 | `text-[10px]` / `text-[11px]` | 小字号高密度 |

### 6.3 频段徽标

| 频段 | 配色 |
|---|---|
| 6G | violet |
| 5G | sky |
| 2.4G | emerald |

### 6.4 动效

克制使用，只在状态切换时给反馈：

- 按钮 hover：`transition-colors duration-150`
- 表格行 hover：`transition-colors duration-100`
- 不使用入场动画，避免干扰数据阅读

## 7. 空态与错误态

| 场景 | 表现 |
|---|---|
| 未载入文件 | `DropZone` 全屏拖放区 |
| 解析中 | 进度条 + 已读字节数 |
| 解析失败 | 错误消息 + 重试入口 |
| 无异常 | 异常表显示「未检测到异常」 |
| 无解密结果 | 解密视图提示「请先在左侧输入口令」 |
| 部分帧跳过 | `ParseDiagnostics` 顶部条展示统计 |

## 8. 可访问性

- 所有交互元素有 `cursor-pointer` 或明确的 hover 反馈
- 键盘可完成异常点导航
- 输入框内不劫持方向键
- 颜色不是唯一信息载体（异常同时有文字标签）
