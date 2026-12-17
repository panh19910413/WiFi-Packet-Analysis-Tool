/**
 * 侧边栏容器：按当前视图挂载五个面板组件（资源管理器 / 流分析 / 异常诊断 / 解密 / 信道资源）。
 * 各面板实现位于 src/components/panels/，此处只负责视图切换与容器外观。
 */
import { useWorkbench } from "@/lib/store";
import { VIEW_META } from "@/lib/types";
import { ExplorerPanel } from "@/components/panels/ExplorerPanel";
import { StreamListPanel } from "@/components/panels/StreamListPanel";
import { AnomalyListPanel } from "@/components/panels/AnomalyListPanel";
import { DecryptPanel } from "@/components/panels/DecryptPanel";
import { ChannelPanel } from "@/components/panels/ChannelPanel";

const PANELS = {
  explorer: ExplorerPanel,
  streams: StreamListPanel,
  anomalies: AnomalyListPanel,
  decrypt: DecryptPanel,
  channel: ChannelPanel,
} as const;

export function Sidebar() {
  const { view, sidebarOpen } = useWorkbench();
  const Panel = PANELS[view];

  if (!sidebarOpen) return null;

  return (
    <aside className="flex w-[268px] shrink-0 flex-col border-r border-hairline bg-desk-850">
      <div className="flex h-9 shrink-0 items-center gap-1.5 border-b border-hairline px-3">
        <span className="text-[11px] font-medium text-desk-100">{VIEW_META[view].title}</span>
      </div>
      <Panel />
    </aside>
  );
}
