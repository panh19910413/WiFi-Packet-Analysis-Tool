// ============ 密钥与解密控制面板 ============
import { useEffect, useRef, useState } from 'react';
import { FileKey2, KeyRound, Trash2, Upload, CheckCircle2, XCircle, ShieldCheck } from 'lucide-react';
import { useAnalysis, importEapol } from '@/lib/analysis-store';
import type { KeyInput } from '@/types/pcap';

export function KeyPanel() {
  const { state, dispatch } = useAnalysis();
  const dec = state.decryption;
  const [kind, setKind] = useState<'passphrase' | 'pmk'>('passphrase');
  const [ssid, setSsid] = useState('');
  const [value, setValue] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const canSubmit =
    value.trim().length > 0 && (kind === 'pmk' ? /^[0-9a-fA-F]{64}$/.test(value.trim()) : ssid.trim().length > 0);

  // 验收辅助：?ssid=<SSID>&pass=<密码> 时自动应用一次口令（仅首轮、去重）
  const autoApplied = useRef(false);
  useEffect(() => {
    // 等 source 就绪再应用：避免口令先于 pcap 载入导致 MIC 链路不重跑
    if (autoApplied.current || state.decryption.keys.length || !state.summary) return;
    const q = new URLSearchParams(window.location.search);
    const s = q.get('ssid'); const p = q.get('pass');
    if (s && p && p.length >= 8) {
      autoApplied.current = true;
      dispatch({ type: 'ADD_KEY', key: { kind: 'passphrase', ssid: s, value: p } });
    }
  }, [state.decryption.keys.length, dispatch]);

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

  function onPickFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (f) void importEapol(f, dispatch);
    e.target.value = '';
  }

  return (
    <div className="flex flex-col gap-2 p-3">
      <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
        <KeyRound size={12} className="text-primary" /> WPA2 解密
      </div>

      {/* 密钥录入 */}
      <div className="rounded-md border border-border/60 bg-card/50 p-2.5 space-y-2">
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
        <ul className="space-y-1">
          {dec.keys.map((k, i) => (
            <li key={i} className="flex items-center gap-1.5 rounded border border-border/40 bg-secondary/40 px-2 py-1 text-[11px]">
              <FileKey2 size={11} className="shrink-0 text-muted-foreground" />
              <span className="truncate">
                {k.kind === 'passphrase' ? `${k.ssid ?? '?'} / ${'*'.repeat(Math.min(k.value.length, 12))}` : `PMK ${k.value.slice(0, 10)}…`}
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

      {/* 握手状态 */}
      {dec.handshakes.length > 0 && (
        <div className="space-y-1">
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
        <div className="rounded border border-border/40 bg-secondary/30 px-2 py-1.5">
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

      {dec.lastError && <p className="text-[10.5px] leading-snug text-amber-400">{dec.lastError}</p>}

      {!state.summary && (
        <p className="text-[10.5px] leading-snug text-muted-foreground">先解析 pcap 文件后，可在此录入密码或导入握手包进行解密。</p>
      )}
    </div>
  );
}
