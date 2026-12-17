import { useRef, useState } from "react";
import { FileText, KeyRound, Lock, LockOpen, ShieldCheck, ShieldAlert, Trash2, Loader2, Upload } from "lucide-react";
import { useWorkbench, workbenchActions } from "@/lib/store";
import type { KeyKind } from "@/lib/types";

const PMK_PATTERN = /^[0-9a-fA-F]{64}$/;

export function DecryptPanel() {
  const { parse, keys, decrypt, loading, handshakeImport } = useWorkbench();
  const [ssid, setSsid] = useState("");
  const [secret, setSecret] = useState("");
  const [kind, setKind] = useState<KeyKind>("passphrase");
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);

  const disabled = !parse || busy;

  const validate = (): string | null => {
    if (!ssid.trim() || !secret.trim()) return "请填写 SSID 与密码";
    if (kind === "pmk" && !PMK_PATTERN.test(secret.trim())) return "需为 64 位十六进制字符（32 字节）";
    if (kind === "passphrase" && (secret.trim().length < 8 || secret.trim().length > 63)) {
      return "密码长度需为 8-63 个字符";
    }
    return null;
  };

  const submit = async () => {
    if (disabled) return;
    const message = validate();
    if (message) {
      setError(message);
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await workbenchActions.installKey({ ssid: ssid.trim(), kind, secret: secret.trim() });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-3 p-3 text-[12px]">
      <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.14em] text-desk-300">
        <KeyRound size={12} className="text-signal-400" />
        WPA2 密钥
      </div>

      {!parse ? (
        <p className="rounded-md border border-hairline bg-desk-850 px-2.5 py-2 leading-5 text-desk-300">
          先解析 pcap 文件后，可在此录入密码或导入握手包进行解密。
        </p>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-1 rounded-md border border-hairline bg-desk-850 p-0.5">
            {(["passphrase", "pmk"] as KeyKind[]).map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => {
                  setKind(option);
                  setError(null);
                }}
                className={`rounded px-2 py-1 text-[11px] transition-colors duration-200 ${
                  kind === option ? "bg-signal-500/15 text-signal-300" : "text-desk-300 hover:text-desk-100"
                }`}
              >
                {option === "passphrase" ? "密码" : "PMK 十六进制"}
              </button>
            ))}
          </div>

          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-desk-300">目标 AP 的 SSID</span>
            <input
              value={ssid}
              onChange={(event) => {
                setSsid(event.target.value);
                setError(null);
              }}
              placeholder="Office-5G"
              className="rounded-md border border-hairline bg-desk-900 px-2 py-1.5 font-mono text-[11px] text-desk-100 outline-none transition-colors duration-200 placeholder:text-desk-500 focus:border-signal-400/60"
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-desk-300">
              {kind === "passphrase" ? "密码（8-63 字符）" : "32 字节 PMK（64 hex）"}
            </span>
            <input
              value={secret}
              onChange={(event) => {
                setSecret(event.target.value);
                setError(null);
              }}
              type={kind === "passphrase" ? "password" : "text"}
              placeholder={kind === "passphrase" ? "••••••••" : "0f1e2d…"}
              className="rounded-md border border-hairline bg-desk-900 px-2 py-1.5 font-mono text-[11px] text-desk-100 outline-none transition-colors duration-200 placeholder:text-desk-500 focus:border-signal-400/60"
            />
          </label>

          {error && (
            <p className="rounded border border-rose-400/40 bg-rose-500/10 px-2 py-1 text-[10px] leading-4 text-rose-300">
              {error}
            </p>
          )}

          <button
            type="button"
            onClick={() => void submit()}
            disabled={disabled}
            className="flex items-center justify-center gap-1.5 rounded-md bg-signal-500 px-2 py-1.5 text-[11px] font-medium text-desk-950 transition-colors duration-200 hover:bg-signal-400 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {busy ? <Loader2 size={12} className="animate-spin" /> : <LockOpen size={12} />}
            应用密钥
          </button>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              disabled={disabled}
              className="flex flex-1 items-center justify-center gap-1.5 rounded-md border border-hairline bg-desk-800 px-2 py-1.5 text-[11px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300 disabled:opacity-40"
              title="当前抓包缺少握手时，导入单独抓到的四次握手补解密"
            >
              <Upload size={11} /> 导入 EAPOL 握手 pcap
            </button>
            <input
              ref={fileRef}
              type="file"
              accept=".pcap,.pcapng,.cap"
              className="hidden"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void workbenchActions.importHandshakePcap(file);
                event.target.value = "";
              }}
            />
          </div>
          {handshakeImport && (
            <p className="rounded border border-signal-400/25 bg-signal-500/[0.07] px-2 py-1 font-mono text-[10px] leading-4 text-signal-200">
              已导入 {handshakeImport.fileName} · {handshakeImport.count} 个 EAPOL 帧（msg {handshakeImport.msgs.join("/")}）
            </p>
          )}
        </>
      )}

      <div className="rounded-md border border-hairline bg-desk-850 p-2.5">
        <div className="mb-1.5 flex items-center justify-between text-[11px] text-desk-300">
          <span>解密状态</span>
          <span className="font-mono text-desk-200">
            {decrypt.decryptedFrames}/{decrypt.encryptedFrames}
          </span>
        </div>
        <div className="h-1 overflow-hidden rounded-full bg-desk-700">
          <div
            className="h-full rounded-full bg-gradient-to-r from-signal-500 to-signal-300 transition-all duration-500"
            style={{
              width: `${decrypt.encryptedFrames ? Math.round((decrypt.decryptedFrames / decrypt.encryptedFrames) * 100) : 0}%`,
            }}
          />
        </div>
        <p className="mt-2 font-mono text-[10px] text-desk-300">
          加密帧总数：{decrypt.encryptedFrames} · 已安装密钥对：{decrypt.keysInstalled}
        </p>
        <div className="mt-1.5 flex items-center gap-1.5 text-[11px]">
          {decrypt.handshakeFound ? (
            <ShieldCheck size={12} className="text-emerald-400" />
          ) : (
            <ShieldAlert size={12} className="text-amber-400" />
          )}
          <span className={decrypt.handshakeFound ? "text-emerald-300" : "text-amber-300"}>
            {decrypt.handshakeFound ? "已捕获四次握手" : "未发现 EAPOL 握手"}
          </span>
        </div>
        {decrypt.message && <p className="mt-1.5 leading-5 text-rose-300">{decrypt.message}</p>}
        <button
          type="button"
          onClick={workbenchActions.openDecryptedFrames}
          disabled={decrypt.decryptedFrames === 0}
          className="mt-2 flex w-full items-center justify-center gap-1.5 rounded border border-hairline bg-desk-800 px-2 py-1 text-[11px] text-desk-200 transition-colors duration-200 hover:border-signal-400/40 hover:text-signal-300 disabled:opacity-40"
        >
          <FileText size={11} /> 查看解密明文帧（{decrypt.decryptedFrames}）
        </button>
      </div>

      <div className="flex flex-col gap-1.5">
        <div className="text-[11px] text-desk-300">四次握手（{decrypt.handshakes.length}）</div>
        {decrypt.handshakes.length === 0 ? (
          <p className="rounded-md border border-dashed border-hairline px-2.5 py-2 text-[10px] leading-4 text-desk-500">
            该文件中未发现 EAPOL 四次握手帧。
          </p>
        ) : (
          decrypt.handshakes.map((hs) => (
            <div
              key={hs.id}
              className="flex items-center gap-1.5 rounded-md border border-hairline bg-desk-850 px-2 py-1 text-[10px]"
            >
              {hs.decrypted ? (
                <ShieldCheck size={11} className="shrink-0 text-emerald-400" />
              ) : hs.complete ? (
                <ShieldAlert size={11} className="shrink-0 text-amber-400" />
              ) : (
                <KeyRound size={11} className="shrink-0 text-desk-500" />
              )}
              <span className="truncate font-mono text-desk-200">
                {hs.sta.replace(/:/g, "")} ↔ {hs.ap.replace(/:/g, "")}
              </span>
              <span className={`ml-auto shrink-0 ${hs.decrypted ? "text-emerald-400" : "text-desk-300"}`}>
                {hs.decrypted ? "已解密" : hs.complete ? "待校验" : `msg${hs.msgCount}/4`}
              </span>
            </div>
          ))
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <div className="text-[11px] text-desk-300">已安装密钥（{keys.length}）</div>
        {keys.length === 0 ? (
          <p className="rounded-md border border-dashed border-hairline px-2.5 py-2 text-[11px] leading-5 text-desk-500">
            暂无密钥。录入 SSID 与口令后，加密数据帧会自动解密。
          </p>
        ) : (
          keys.map((key) => (
            <div
              key={key.id}
              className="group flex items-start gap-2 rounded-md border border-hairline bg-desk-850 px-2.5 py-2 transition-colors duration-200 hover:border-signal-400/30"
            >
              {key.installed ? (
                <Lock size={12} className="mt-0.5 text-emerald-400" />
              ) : (
                <Lock size={12} className="mt-0.5 text-rose-400" />
              )}
              <div className="min-w-0 flex-1">
                <div className="truncate font-mono text-[11px] text-desk-100">{key.ssid}</div>
                <div className="mt-0.5 text-[10px] leading-4 text-desk-300">{key.note}</div>
              </div>
              <button
                type="button"
                onClick={() => workbenchActions.removeKey(key.id)}
                className="rounded p-1 text-desk-500 opacity-0 transition-all duration-200 hover:bg-rose-500/10 hover:text-rose-300 group-hover:opacity-100"
                aria-label="删除密钥"
              >
                <Trash2 size={11} />
              </button>
            </div>
          ))
        )}
      </div>

      {loading && <p className="text-[11px] text-desk-300">正在处理…</p>}
    </div>
  );
}
