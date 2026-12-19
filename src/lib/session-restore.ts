// ============ 会话恢复执行：把快照还原成一次真实分析 ============
// 三种来源分别处理，绝不假装成功：
//   remote → 重新拉取并流式扫描（完整还原）
//   handle → 先要读权限，再流式扫描（完整还原）
//   file   → 用结论快照恢复只读视图，并明确告知逐帧复核需重新选择文件
import type { AnalysisSummary } from '@/types/pcap';
import { parseFileStreaming } from './analysis-store';
import { makeRemoteHandle, verifyRemotePcap } from './remote-fetch';
import { setSessionRemoteUrl, type PersistableHandle, type SessionSnapshot } from './session-store';

export type RestoreOutcome = 'full' | 'digest';

/** 向用户要一次读取授权；不支持权限 API 的句柄按可用处理（getFile 会自己失败） */
async function ensureReadPermission(h: PersistableHandle): Promise<boolean> {
  try {
    if (h.queryPermission) {
      const st = await h.queryPermission({ mode: 'read' });
      if (st === 'granted') return true;
    }
    if (h.requestPermission) {
      const st = await h.requestPermission({ mode: 'read' });
      return st === 'granted';
    }
    return true;
  } catch (e) {
    console.warn('[session-restore] 授权失败', e);
    return false;
  }
}

/**
 * 恢复会话。返回 full 表示已重新解析（帧、解密、协议树都可用）；
 * 返回 digest 表示只恢复了结论视图（本地文件无法重读）。
 */
export async function restoreSession(
  snap: SessionSnapshot,
  dispatch: (a: { type: 'RESTORE_SESSION'; summary: AnalysisSummary; events: NonNullable<SessionSnapshot['digest']>['events']; utilization: NonNullable<SessionSnapshot['digest']>['utilization']; flowId: string | null; anomalyId: string | null; groupId: string | null }) => void,
): Promise<RestoreOutcome> {
  const ui = { flowId: snap.ui.flowId ?? null, anomalyId: snap.ui.anomalyId ?? null, groupId: snap.ui.groupId ?? null };

  if (snap.source.kind === 'remote') {
    const url = snap.source.url;
    setSessionRemoteUrl(url);
    const size = await verifyRemotePcap(url);
    const handle = makeRemoteHandle(url, size);
    await parseFileStreaming(handle, snap.name, size, dispatch as never);
    return 'full';
  }

  if (snap.source.kind === 'handle') {
    if (!(await ensureReadPermission(snap.source.handle))) {
      throw new Error('没有获得该文件的读取权限，无法恢复会话；可重新拖入同一文件继续');
    }
    const file = await snap.source.handle.getFile();
    await parseFileStreaming(snap.source.handle, file.name || snap.name, file.size || snap.size, dispatch as never);
    return 'full';
  }

  if (!snap.digest) {
    throw new Error('该会话没有保存结论快照（超大抓包不存快照），请重新拖入同一文件');
  }
  const digest = snap.digest;
  const summary: AnalysisSummary = {
    fileName: snap.name,
    fileSize: snap.size,
    linktype: snap.linktype,
    captureStart: snap.captureStart,
    captureEnd: snap.captureEnd,
    totalFrames: snap.totalFrames,
    parsedFrames: snap.totalFrames,
    frames: [],
    flows: digest.flows,
    anomalies: digest.anomalies,
    warnings: digest.warnings,
  };
  dispatch({
    type: 'RESTORE_SESSION',
    summary,
    events: digest.events,
    utilization: digest.utilization,
    ...ui,
  });
  return 'digest';
}
