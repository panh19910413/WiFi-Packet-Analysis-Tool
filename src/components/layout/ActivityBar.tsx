import { FolderTree, GitCompareArrows, KeyRound, Radio, TriangleAlert } from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import { VIEW_META, type ViewId } from "@/lib/types";
import { cn } from "@/lib/utils";

interface Item {
  id: ViewId;
  Icon: typeof Radio;
  badge?: number;
}

export function ActivityBar() {
  const { view, anomalies, streams, keys, parse } = useWorkbench();

  const critical = anomalies.filter((a) => a.severity === "critical").length;
  const items: Item[] = [
    { id: "explorer", Icon: FolderTree },
    { id: "streams", Icon: GitCompareArrows, badge: streams.length },
    { id: "anomalies", Icon: TriangleAlert, badge: critical || anomalies.length },
    { id: "decrypt", Icon: KeyRound, badge: keys.length },
    { id: "channel", Icon: Radio },
  ];

  return (
    <nav
      aria-label="工作台视图"
      className="flex w-12 shrink-0 flex-col items-center gap-1 border-r border-hairline bg-desk-950 py-2"
    >
      {items.map(({ id, Icon, badge }) => {
        const active = view === id;
        return (
          <button
            key={id}
            type="button"
            onClick={() => workbenchActions.setView(id)}
            title={VIEW_META[id].label}
            aria-label={VIEW_META[id].label}
            aria-current={active ? "page" : undefined}
            className={cn(
              "group relative flex h-10 w-10 items-center justify-center rounded-md transition-colors duration-200",
              active
                ? "bg-desk-800 text-signal-300"
                : "text-desk-300 hover:bg-desk-800/70 hover:text-desk-100",
            )}
          >
            <span
              className={cn(
                "absolute left-0 top-1/2 h-5 w-[2px] -translate-y-1/2 rounded-r bg-signal-400 transition-opacity duration-200",
                active ? "opacity-100" : "opacity-0",
              )}
            />
            <Icon size={17} strokeWidth={1.8} />
            {!!badge && badge > 0 && (
              <span
                className={cn(
                  "absolute right-1 top-1 min-w-[14px] rounded-full px-1 text-center font-mono text-[9px] leading-[14px]",
                  id === "anomalies" && critical > 0
                    ? "bg-rose-500 text-white"
                    : "bg-desk-600 text-desk-100",
                )}
              >
                {badge > 99 ? "99+" : badge}
              </span>
            )}
            <span className="pointer-events-none absolute left-12 z-30 hidden whitespace-nowrap rounded border border-hairline bg-desk-800 px-2 py-1 text-[11px] text-desk-100 shadow-lg group-hover:block">
              {VIEW_META[id].label}
            </span>
          </button>
        );
      })}

      <div className="mt-auto flex flex-col items-center gap-2 pb-1">
        <span
          className={cn(
            "h-1.5 w-1.5 rounded-full",
            parse ? "bg-signal-400 animate-desk-pulse" : "bg-desk-500",
          )}
          title={parse ? "已载入抓包" : "未载入抓包"}
        />
        <span className="font-mono text-[9px] tracking-widest text-desk-500">v2.0</span>
      </div>
    </nav>
  );
}
