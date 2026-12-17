/**
 * 工作台全局状态（零依赖的极简外部 store，基于 useSyncExternalStore）。
 *
 * 约定：
 *  - 组件通过 `useWorkbench()` 取整个 state（引用稳定，仅在 set 时变化）
 *  - 动作统一从 `workbenchActions` 调用，不在组件里直接改 state
 */
import { useSyncExternalStore } from "react";
import { parseCapture } from "./pcap/parser";
import { buildDemoParseResult } from "./demo";
import { buildStreams } from "./analysis/streams";
import { detectAnomalies } from "./analysis/anomalies";
import { analyzeChannels } from "./analysis/channel";
import { installWpaKey } from "./pcap/decrypt";
import { buildContextPcap, buildContextsZip } from "./export/context-pcap";
import { buildDemoPcap } from "./export/demo-pcap";
import {
  ANOMALY_LABEL,
  EMPTY_DECRYPT,
  type AnomalyPoint,
  type EditorTab,
  type KeyInput,
  type LogLine,
  type ParseResult,
  type ViewId,
  type WifiFrame,
  type Workbench,
  type WorkbenchState,
} from "./types";

const initialState: WorkbenchState = {
  parse: null,
  streams: [],
  anomalies: [],
  channels: [],
  keys: [],
  decrypt: EMPTY_DECRYPT,
  view: "explorer",
  sidebarOpen: true,
  selectedStreamId: null,
  selectedAnomalyId: null,
  selectedFrameIndex: null,
  tabs: [{ id: "welcome", kind: "welcome", title: "欢迎" }],
  activeTabId: "welcome",
  loading: false,
  exporting: false,
  error: null,
  logs: [],
  contextRadius: 12,
  handshakeFrames: [],
  handshakeImport: null,
};

let state: WorkbenchState = initialState;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

function setState(patch: Partial<WorkbenchState>) {
  state = { ...state, ...patch };
  emit();
}

function getState(): WorkbenchState {
  return state;
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useWorkbench(): WorkbenchState {
  return useSyncExternalStore(subscribe, getState, getState);
}

const MAX_LOGS = 240;

function stamp(): number {
  return Date.now();
}

function pushLog(level: LogLine["level"], text: string) {
  const line: LogLine = { id: `log-${stamp()}-${Math.random().toString(36).slice(2, 7)}`, ts: stamp(), level, text };
  setState({ logs: [...state.logs, line].slice(-MAX_LOGS) });
}

function derive(parse: ParseResult, frames: WifiFrame[]) {
  const streams = buildStreams(frames);
  const anomalies = detectAnomalies(frames, streams);
  const channels = analyzeChannels(frames);
  const decrypted = frames.filter((f) => f.decrypted).length;
  const encrypted = frames.filter((f) => f.protectedFrame).length;
  return { streams, anomalies, channels, encrypted, decrypted };
}

function openTab(tab: EditorTab) {
  const exists = state.tabs.find((t) => t.id === tab.id);
  if (exists) {
    setState({ activeTabId: exists.id, tabs: state.tabs.map((t) => (t.id === exists.id ? { ...t, title: tab.title } : t)) });
    return;
  }
  setState({ tabs: [...state.tabs, tab], activeTabId: tab.id });
}

function dropTab(id: string) {
  const nextTabs = state.tabs.filter((t) => t.id !== id);
  if (nextTabs.length === 0) {
    const welcome: EditorTab = { id: "welcome", kind: "welcome", title: "欢迎" };
    setState({ tabs: [welcome], activeTabId: welcome.id });
    return;
  }
  const activeTabId = state.activeTabId === id ? nextTabs[nextTabs.length - 1].id : state.activeTabId;
  setState({ tabs: nextTabs, activeTabId });
}

function download(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function safeName(name: string): string {
  return name.replace(/[^\w.-]+/g, "_").replace(/_+/g, "_").slice(0, 60) || "capture";
}

async function applyParse(result: ParseResult, sourceLabel: string) {
  const derived = derive(result, result.frames);
  const overview: EditorTab = { id: "overview", kind: "overview", title: "分析概览" };
  setState({
    parse: result,
    streams: derived.streams,
    anomalies: derived.anomalies,
    channels: derived.channels,
    keys: [],
    handshakeFrames: [],
    handshakeImport: null,
    decrypt: {
      ...EMPTY_DECRYPT,
      encryptedFrames: derived.encrypted,
      decryptedFrames: derived.decrypted,
      handshakeFound: result.frames.some((f) => f.eapol !== null),
    },
    exporting: false,
    tabs: [overview, { id: "welcome", kind: "welcome", title: "欢迎" }],
    activeTabId: overview.id,
    selectedStreamId: derived.streams[0]?.id ?? null,
    selectedAnomalyId: null,
    selectedFrameIndex: derived.anomalies[0]?.frameIndex ?? null,
    loading: false,
    error: null,
    view: "streams",
  });
  pushLog(
    "success",
    `已解析 ${sourceLabel}：${result.frames.length} 帧 · ${derived.streams.length} 条流 · ${derived.anomalies.length} 个异常点 · ${result.parseMs}ms`,
  );
  for (const warning of result.warnings) pushLog("warn", warning);
}

export const workbenchActions = {
  async loadFile(file: File) {
    setState({ loading: true, error: null });
    pushLog("info", `读取文件 ${file.name}（${(file.size / 1024 / 1024).toFixed(2)} MB）`);
    try {
      const buffer = await file.arrayBuffer();
      const result = await parseCapture(buffer, file.name);
      if (result.frames.length === 0) {
        setState({ loading: false, error: "未解析到任何 802.11 帧，请确认抓包链路层类型" });
        pushLog("error", "未解析到任何 802.11 帧");
        return;
      }
      await applyParse(result, file.name);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setState({ loading: false, error: message });
      pushLog("error", `解析失败：${message}`);
    }
  },

  async loadDemo() {
    setState({ loading: true, error: null });
    pushLog("info", "载入演示抓包（办公室 5G 环境）");
    try {
      const result = await buildDemoParseResult();
      await applyParse(result, "演示抓包");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setState({ loading: false, error: message });
      pushLog("error", `演示数据加载失败：${message}`);
    }
  },

  clear() {
    setState({
      parse: null,
      streams: [],
      anomalies: [],
      channels: [],
      keys: [],
      decrypt: EMPTY_DECRYPT,
      tabs: [{ id: "welcome", kind: "welcome", title: "欢迎" }],
      activeTabId: "welcome",
      selectedStreamId: null,
      selectedAnomalyId: null,
      selectedFrameIndex: null,
      error: null,
      loading: false,
      exporting: false,
      view: "explorer",
    });
    pushLog("info", "已清空当前抓包");
  },

  setView(view: ViewId) {
    setState({ view, sidebarOpen: true });
  },

  toggleSidebar() {
    setState({ sidebarOpen: !state.sidebarOpen });
  },

  selectStream(id: string | null) {
    setState({ selectedStreamId: id });
  },

  openStream(id: string) {
    const stream = state.streams.find((s) => s.id === id);
    setState({ selectedStreamId: id });
    openTab({
      id: `stream:${id}`,
      kind: "stream",
      title: `流 · ${stream ? stream.sta.slice(-8) : id}`,
      hint: stream?.ssid ?? undefined,
      refId: id,
    });
  },

  selectAnomaly(id: string | null) {
    const anomaly = state.anomalies.find((a) => a.id === id);
    setState({ selectedAnomalyId: id, selectedFrameIndex: anomaly?.frameIndex ?? state.selectedFrameIndex });
  },

  openAnomaly(id: string) {
    const anomaly = state.anomalies.find((a) => a.id === id);
    if (!anomaly) return;
    setState({ selectedAnomalyId: id, selectedFrameIndex: anomaly.frameIndex });
    openTab({
      id: `anomaly:${id}`,
      kind: "anomaly",
      title: `${ANOMALY_LABEL[anomaly.kind]} · #${anomaly.frameIndex}`,
      refId: id,
    });
  },

  openFrame(index: number) {
    setState({ selectedFrameIndex: index });
    openTab({ id: `frame:${index}`, kind: "frame", title: `帧 #${index}`, refId: String(index) });
  },

  openChannel(bssid: string) {
    openTab({ id: `channel:${bssid}`, kind: "channel", title: `BSS · ${bssid.slice(-8)}`, refId: bssid });
  },

  openOverview() {
    openTab({ id: "overview", kind: "overview", title: "分析概览" });
  },

  openDecryptedFrames() {
    openTab({ id: "decrypted", kind: "decrypted", title: "解密明文帧" });
  },

  closeTab(id: string) {
    dropTab(id);
  },

  setActiveTab(id: string) {
    setState({ activeTabId: id });
  },

  async installKey(input: KeyInput) {
    if (!state.parse) {
      setState({ error: "请先解析抓包文件" });
      return;
    }
    pushLog("info", `安装密钥：${input.ssid}（${input.kind === "pmk" ? "PMK" : "口令"}）`);
    try {
      const result = await installWpaKey(state.parse.frames, { ...input, handshakeFrames: state.handshakeFrames });
      const shifted = state.parse.frames.map((frame) => {
        const updated = result.frames.find((f) => f.index === frame.index);
        return updated ?? frame;
      });
      const derived = derive(state.parse, shifted);
      setState({
        parse: { ...state.parse, frames: shifted },
        streams: derived.streams,
        anomalies: derived.anomalies,
        channels: derived.channels,
        keys: [...state.keys, result.key],
        decrypt: result.summary,
        error: result.summary.message && result.summary.decryptedFrames === 0 ? result.summary.message : null,
      });
      pushLog(
        result.key.installed ? "success" : "warn",
        `${result.key.ssid}: ${result.key.note}（解密 ${result.summary.decryptedFrames} 帧）`,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setState({ error: message });
      pushLog("error", `密钥安装失败：${message}`);
    }
  },

  removeKey(id: string) {
    const nextKeys = state.keys.filter((k) => k.id !== id);
    setState({ keys: nextKeys, decrypt: { ...state.decrypt, keysInstalled: nextKeys.length } });
    pushLog("info", "已移除密钥");
  },

  async exportContext(anomalyId: string) {
    const anomaly = state.anomalies.find((a) => a.id === anomalyId);
    if (!anomaly || !state.parse) return;
    const blob = buildContextPcap(state.parse.frames, anomaly.frameIndex, state.contextRadius);
    download(blob, `${safeName(state.parse.fileName)}_ctx_${anomaly.frameIndex}_${anomaly.kind}.pcap`);
    pushLog("success", `已导出上下文窗口（${state.contextRadius * 2 + 1} 帧）· ${ANOMALY_LABEL[anomaly.kind]}`);
  },

  async exportAllContexts() {
    if (!state.parse || state.anomalies.length === 0 || state.exporting) return;
    setState({ exporting: true });
    pushLog("info", `打包 ${state.anomalies.length} 个异常点上下文窗口…`);
    try {
      const blob = await buildContextsZip(state.parse.frames, state.anomalies, state.contextRadius);
      download(blob, `${safeName(state.parse.fileName)}_anomaly_contexts.zip`);
      setState({ exporting: false });
      pushLog("success", `已备份 ${state.anomalies.length} 个窗口`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setState({ exporting: false, error: `打包失败：${message}` });
      pushLog("error", `打包失败：${message}`);
    }
  },

  async downloadDemoPcap() {
    try {
      const blob = await buildDemoPcap();
      download(blob, "office-5g-demo.pcap");
      pushLog("success", `已导出典型测试 pcap（${(blob.size / 1024).toFixed(1)} KB）`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setState({ error: `导出失败：${message}` });
      pushLog("error", `导出失败：${message}`);
    }
  },

  async importHandshakePcap(file: File) {
    if (!state.parse) {
      setState({ error: "请先解析抓包文件" });
      return;
    }
    pushLog("info", `导入握手包：${file.name}`);
    try {
      const buffer = await file.arrayBuffer();
      const result = await parseCapture(buffer, file.name);
      const handshakeFrames = result.frames.filter((f) => f.eapol !== null);
      if (handshakeFrames.length === 0) {
        setState({ error: "该握手包中未发现 EAPOL 帧" });
        pushLog("warn", "该握手包中未发现 EAPOL 帧");
        return;
      }
      const msgs = Array.from(new Set(handshakeFrames.map((f) => f.eapol!.msg))).sort((a, b) => a - b);
      setState({
        handshakeFrames,
        handshakeImport: { fileName: file.name, count: handshakeFrames.length, msgs },
        decrypt: { ...state.decrypt, handshakeFound: true },
      });
      pushLog("success", `已导入握手包：${handshakeFrames.length} 个 EAPOL 帧（msg ${msgs.join("/")}）`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setState({ error: `握手包解析失败：${message}` });
      pushLog("error", `握手包解析失败：${message}`);
    }
  },

  setContextRadius(radius: number) {
    setState({ contextRadius: Math.max(1, Math.min(80, Math.round(radius))) });
  },

  pushLog,
};

export const workbench: Workbench = { ...initialState, ...workbenchActions };

export function getWorkbenchState(): WorkbenchState {
  return state;
}

export function useSelectedAnomaly(): AnomalyPoint | null {
  const workbenchState = useWorkbench();
  return workbenchState.anomalies.find((a) => a.id === workbenchState.selectedAnomalyId) ?? null;
}
