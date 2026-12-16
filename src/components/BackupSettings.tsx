// ============ 结果输出目录设置：批量备份 ZIP 的落盘位置（内联 FolderCog 子组件）============
import { useEffect, useState } from 'react';
import { Check, FolderCog, X } from 'lucide-react';
import { supportsBackupDir, getBackupDirName, pickBackupDir, clearBackupDir, ensureBackupDirLoaded } from '@/lib/backup-store';

export function BackupSettings() {
  const [name, setName] = useState<string | null>(getBackupDirName());
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  // 启动恢复是异步的（IndexedDB），挂载后再同步一次已保存的目录名
  useEffect(() => {
    let alive = true;
    void ensureBackupDirLoaded().then((n) => { if (alive && n) setName(n); });
    return () => { alive = false; };
  }, []);

  if (!supportsBackupDir()) {
    return (
      <p className="text-[10.5px] leading-tight text-muted-foreground">
        当前浏览器不支持选择本地结果输出目录，ZIP 将通过浏览器下载保存。
      </p>
    );
  }

  async function onPick() {
    setBusy(true);
    try {
      const n = await pickBackupDir(); // 用户取消会抛 AbortError
      setName(n);
      setSaved(!!n);
      setTimeout(() => setSaved(false), 2000);
    } catch {
      /* 用户取消选择，保持原设置 */
    } finally {
      setBusy(false);
    }
  }

  async function onClear() {
    await clearBackupDir();
    setName(null);
  }

  return (
    <span className="flex items-center gap-1.5">
      <button
        onClick={onPick}
        disabled={busy}
        title="选择分析结果（批量备份 ZIP 等）的输出目录"
        className="flex items-center gap-1 rounded border border-border/60 px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors duration-150 hover:bg-secondary hover:text-foreground disabled:opacity-40"
      >
        <FolderCog size={12} />
        {name ? (
          <span className="max-w-28 truncate">{name}</span>
        ) : (
          <span>结果输出目录</span>
        )}
      </button>
      {saved && (
        <span className="flex items-center gap-0.5 text-[10.5px] text-emerald-400">
          <Check size={11} /> 已保存
        </span>
      )}
      {name && !saved && (
        <button
          onClick={onClear}
          title="清除结果输出目录，恢复为浏览器下载"
          className="rounded p-0.5 text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
        >
          <X size={11} />
        </button>
      )}
    </span>
  );
}
