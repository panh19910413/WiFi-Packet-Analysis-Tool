// 空口层异常场景合成器：deauth-flood / assoc-reject
import { assembleCtx } from '../demo-synth';

export function build(id: string): ArrayBuffer {
  if (id === 'deauth-flood') return deauthFlood();
  return assocReject();
}

function deauthFlood(): ArrayBuffer {
  // 由 demo-library 原实现迁移：见下方 re-export 桥接
  return requireBridge('deauth-flood');
}

function assocReject(): ArrayBuffer {
  return requireBridge('assoc-reject');
}

function requireBridge(id: string): ArrayBuffer {
  throw new Error(`bridge not wired: ${id}`);
}
