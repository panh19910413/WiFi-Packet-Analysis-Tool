// ============ 密钥与解密控制面板（顶栏抽屉形态） ============
import { useEffect, useRef, useState } from 'react';
import { ChevronDown, Eye, EyeOff, FileKey2, KeyRound, Trash2, Upload, CheckCircle2, XCircle, ShieldCheck } from 'lucide-react';
import { useAnalysis, importEapol } from '@/lib/analysis-store';
import { loadStoredKeys, saveStoredKeys, clearStoredKeys, isMasked, setMasked, type StoredKey } from '@/lib/key-store';
import type { KeyInput } from '@/types/pcap';

/**
 * 顶栏密钥入口：解析开始后默认收起，点击展开配置。
 * 收起态只显示一行摘要（已录入密钥数 / 解密进度），不占用主工作区空间。
 */
export function KeyPanel() {
  const { state, dispatch } = useAnalysis();
  const dec = state.decryption;
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<'passphrase' | 'pmk'>('passphrase');
  const [ssid, setSsid] = useState('');
  const [value, setValue] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [masked, setMaskedUI] = useState(isMasked());
  const fileRef = useRef<HTMLInputElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);

  const canSubmit =
    value.trim().length > 0 && (kind === 'pmk' ? /^[0-9a-fA-F]{64}$/.test(value.trim()) : ssid.trim().length > 0);

  // 启动时恢复上次录入的密钥（store 侧 ADD_KEY 在 source 未就绪时会暂存，解析完成后自动重放推导链路）
  const restored = useRef(false);
  useEffect(() => {
    if (restored.current) return;
    restored.current = true;
    const stored = loadStoredKeys();
    if (stored.length) {
      if (import.meta.env.DEV) console.info('[key-panel] 恢复持久化密钥', stored.length, '条');
      for (const k of stored) dispatch({ type: 'ADD_KEY', key: { kind: k.kind, ssid: k.ssid, value: k.value } });
    }
  }, [dispatch]);

  // 密钥列表变化时同步持久化（去重口径与 store 一致：kind+ssid+value）
  useEffect(() => {
    if (!restored.current) return;
    const uniq = new Map<string, StoredKey>();
    for (const k of dec.keys) uniq.set(`${k.kind}|${k.ssid ?? ''}|${k.value}`, { kind: k.kind, ssid: k.ssid, value: k.value });
    saveStoredKeys([...uniq.values()]);
  }, [dec.keys]);

  // 验收辅助：?ssid=<SSID>&pass=<密码> 时自动应用一次口令（仅首轮、去重）
  const autoApplied = useRef(false);
  const hasSummary = !!state.summary;
  useEffect(() => {
    // 等 source 就绪再应用：避免口令先于 pcap 载入导致 MIC 链路不重跑。
    // 依赖里必须带 hasSummary——旧版只依赖 keys.length，首屏 summary 为空时直接 return，
    // 解析完成后 effect 不会重跑，URL 口令永远不生效（界面表现为「未配置 / 暂无解密钥」）。
    if (autoApplied.current || !hasSummary) return;
    const q = new URLSearchParams(window.location.search);
    const s = q.get('ssid'); const p = q.get('pass');
    if (!s || !p || p.length < 8) return;
    // 本机持久化恢复可能在同一次提交里先到，内容相同时不再重复追加
    const exists = state.decryption.keys.some((k) => k.kind === 'passphrase' && k.ssid === s && k.value === p);
    autoApplied.current = true;
    if (exists) return;
    if (import.meta.env.DEV) console.info('[key-panel] URL 口令自动应用', { ssid: s });
    dispatch({ type: 'ADD_KEY', key: { kind: 'passphrase', ssid: s, value: p } });
  }, [hasSummary, state.decryption.keys, dispatch]);

  // 点击面板外部或按 Esc 收起
  useEffect(() => {
    if (!open) return;
    // 排查日志：确认面板展开时确实挂载在顶栏层叠上下文内（z-40），不被主体内容遮挡
    if (import.meta.env.DEV) console.info('[key-panel] 面板展开', { zIndex: getComputedStyle(rootRef.current?.parentElement ?? document.body).zIndex });
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  function addKey() {
    if (!canSubmit) {
      setErr(kind === 'pmk' ? 'PMK 需为 64 位十六进制字符' : '请填写 SSID 与密码');
      return;
    }
    setErr(null);
    const key: KeyInput = { kind, ssid: kind === 'passphrase' ? ssid.trim() : undefined, value: value.trim() };
    dispatch({ type: 'ADD_KEY', key });
    setValue('');
  }

  function toggleMask() {
    const v = !masked;
    setMaskedUI(v);
    setMasked(v);
  }

  function onClearStored() {
    clearStoredKeys();
    // 逐个移除当前会话密钥（每次删 index 0，直到清空）
    for (let i = dec.keys.length; i > 0; i--) dispatch({ type: 'REMOVE_KEY', index: 0 });
  }

  function onPickFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (f) void importEapol(f, dispatch);
    e.target.value = '';
  }

  const installed = dec.installed.length;
  const summary = installed
    ? `已解密 ${dec.decryptedCount}/${dec.encryptedTotal}`
    : dec.keys.length
      ? `${dec.keys.length} 个密钥待校验`
      : '未配置';

  return (
    <div ref={rootRef} className="relative">
      <button
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        title="WPA2 解密配置"
        className={`flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-[11px] font-medium transition-colors duration-150 ${
          open
            ? 'border-primary/50 bg-primary/15 text-primary'
            : installed
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/15'
              : 'border-border/60 bg-card/60 text-muted-foreground hover:bg-secondary hover:text-foreground'
        }`}
      >
        <KeyRound size={13} />
        <span className="hidden sm:inline">WPA2 解密</span>
        <span className="font-hex text-[10.5px] opacity-80">{summary}</span>
        <ChevronDown size={12} className={`transition-transform duration-200 ${open ? 'rotate-180' : ''}`} />
      </button>

      {open && (
        <div className="absolute right-0 top-[calc(100%+6px)] z-50 w-[320px] rounded-md border border-border/70 bg-popover p-3 shadow-xl shadow-black/40">
          <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            <KeyRound size={12} className="text-primary" /> WPA2 解密
          </div>

          {/* 密钥录入 */}
          <div className="space-y-2 rounded-md border border-border/60 bg-card/50 p-2.5">
            <div className="flex gap-1">
              {(['passphrase', 'pmk'] as const).map((k) => (
                <button
                  key={k}
                  onClick={() => setKind(k)}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${
                    kind === k ? 'bg-primary/15 text-primary ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-secondary'
                  }`}
                >
                  {k === 'passphrase' ? 'SSID+密码' : 'PMK 十六进制'}
                </button>
              ))}
            </div>
            {kind === 'passphrase' && (
              <input
                value={ssid}
                onChange={(e) => setSsid(e.target.value)}
                placeholder="目标 AP 的 SSID"
                className="h-7 w-full rounded border border-border/60 bg-background px-2 text-[12px] outline-none focus:border-primary/60"
              />
            )}
            <div className="flex gap-1.5">
              <input
                value={value}
                onChange={(e) => setValue(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && canSubmit && addKey()}
                placeholder={kind === 'passphrase' ? 'WiFi 密码（8-63 字符）' : '32 字节 PMK（64 hex）'}
                className="font-hex h-7 min-w-0 flex-1 rounded border border-border/60 bg-background px-2 text-[12px] outline-none focus:border-primary/60"
              />
              <button
                onClick={addKey}
                disabled={!canSubmit}
                className="h-7 shrink-0 rounded bg-primary px-2.5 text-[11px] font-semibold text-primary-foreground transition-opacity hover:opacity-90 disabled:opacity-40"
              >
                应用
              </button>
            </div>
            {err && <p className="text-[10.5px] text-red-400">{err}</p>}
            <div className="flex items-center gap-1.5">
              <button
                onClick={() => fileRef.current?.click()}
                className="flex items-center gap-1 rounded border border-border/60 px-2 py-1 text-[11px] text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
              >
                <Upload size={11} /> 导入 EAPOL 握手 pcap
              </button>
              <input ref={fileRef} type="file" accept=".pcap,.pcapng,.cap" className="hidden" onChange={onPickFile} />
            </div>
          </div>

          {/* 已录入密钥列表 */}
          {dec.keys.length > 0 && (
            <ul className="mt-2 space-y-1">
              {dec.keys.map((k, i) => (
                <li key={i} className="flex items-center gap-1.5 rounded border border-border/40 bg-secondary/40 px-2 py-1 text-[11px]">
                  <FileKey2 size={11} className="shrink-0 text-muted-foreground" />
                  {/* SSID 常被 truncate 截断，补 title 便于悬停确认，并允许拖选复制 */}
                  <span
                    className="select-text truncate"
                    title={
                      k.kind === 'passphrase'
                        ? `${k.ssid ?? '?'} / ${masked ? '*'.repeat(Math.min(k.value.length, 12)) : k.value}`
                        : `PMK ${masked ? `${k.value.slice(0, 10)}…` : k.value}`
                    }
                  >
                    {k.kind === 'passphrase'
                      ? `${k.ssid ?? '?'} / ${masked ? '*'.repeat(Math.min(k.value.length, 12)) : k.value}`
                      : masked ? `PMK ${k.value.slice(0, 10)}…` : `PMK ${k.value}`}
                  </span>
                  <button
                    onClick={() => dispatch({ type: 'REMOVE_KEY', index: i })}
                    className="ml-auto shrink-0 text-muted-foreground transition-colors hover:text-red-400"
                    aria-label="删除密钥"
                  >
                    <Trash2 size={11} />
                  </button>
                </li>
              ))}
            </ul>
          )}

          {/* 持久化控制：掩码切换 + 清除已存密钥 */}
          <div className="mt-2 flex items-center justify-between gap-1 text-[10.5px] text-muted-foreground">
            <button
              onClick={toggleMask}
              title={masked ? '点击显示明文密钥' : '点击隐藏密钥内容'}
              className="flex items-center gap-1 rounded px-1.5 py-0.5 transition-colors hover:bg-secondary hover:text-foreground"
            >
              {masked ? <Eye size={11} /> : <EyeOff size={11} />}
              {masked ? '显示密钥' : '隐藏密钥'}
            </button>
            <span className="truncate">密钥仅存本机</span>
            {dec.keys.length > 0 && (
              <button
                onClick={onClearStored}
                title="清除本机保存的全部密钥"
                className="shrink-0 rounded px-1.5 py-0.5 transition-colors hover:bg-secondary hover:text-red-400"
              >
                清除已存
              </button>
            )}
          </div>

          {/* 握手状态 */}
          {dec.handshakes.length > 0 && (
            <div className="mt-2 space-y-1">
              <p className="text-[10.5px] font-medium text-muted-foreground">
                四次握手 {dec.handshakes.filter((h) => h.complete).length}/{dec.handshakes.length}
              </p>
              {dec.handshakes.slice(0, 4).map((h) => {
                const ok = dec.installed.some((p) => p.staMac === h.staMac && p.apMac === h.apMac);
                return (
                  <div key={h.id} className="flex items-center gap-1.5 rounded border border-border/40 bg-secondary/30 px-2 py-1 text-[10.5px]">
                    {ok ? <CheckCircle2 size={11} className="shrink-0 text-emerald-400" /> : h.complete ? <ShieldCheck size={11} className="shrink-0 text-amber-400" /> : <XCircle size={11} className="shrink-0 text-muted-foreground" />}
                    <span className="font-hex truncate">{h.staMac.replace(/:/g, '')} ↔ {h.apMac.replace(/:/g, '')}</span>
                    <span className={`ml-auto shrink-0 ${ok ? 'text-emerald-400' : 'text-muted-foreground'}`}>
                      {ok ? '已解密' : h.complete ? '待校验' : `msg${[h.msg1Frame, h.msg2Frame, h.msg3Frame, h.msg4Frame].filter(Boolean).length}/4`}
                    </span>
                  </div>
                );
              })}
              {dec.handshakes.length > 4 && (
                <p className="px-2 text-[10px] text-muted-foreground">
                  另有 {dec.handshakes.length - 4} 组握手未展开（仅显示前 4 组）
                </p>
              )}
            </div>
          )}

          {/* 解密进度 */}
          {dec.encryptedTotal > 0 && (
            <div className="mt-2 rounded border border-border/40 bg-secondary/30 px-2 py-1.5">
              <div className="flex items-baseline justify-between text-[10.5px]">
                <span className="text-muted-foreground">加密数据帧</span>
                <span className={`font-hex font-semibold ${dec.decryptedCount > 0 ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {dec.decryptedCount}/{dec.encryptedTotal}
                </span>
              </div>
              <div className="mt-1 h-1 overflow-hidden rounded-full bg-border/50">
                <div
                  className="h-full rounded-full bg-emerald-500 transition-all duration-300"
                  style={{ width: `${Math.min(100, (dec.decryptedCount / Math.max(1, dec.encryptedTotal)) * 100)}%` }}
                />
              </div>
            </div>
          )}

          {dec.lastError && <p className="mt-2 text-[10.5px] leading-snug text-amber-400">{dec.lastError}</p>}

          {!state.summary && (
            <p className="mt-2 text-[10.5px] leading-snug text-muted-foreground">先解析 pcap 文件后，可在此录入密码或导入握手包进行解密。</p>
          )}
        </div>
      )}
    </div>
  );
}
