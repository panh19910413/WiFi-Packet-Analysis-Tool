// ============ 异常类型徽标：几何形状编码协议层 + 颜色编码类型 ============
// 37 类异常共用一条色阶，同色项（TCP重传/空口重传、响应缓慢/重复ACK）并排时难以分辨。
// 这里把「层」做成第二通道：每层一个几何形状与浅色，颜色仍表示类型本身。
// 所有需要展示异常类型的组件都走这个组件，避免各写一套导致形状和层名对不上。
import { FRAME_STATUS_META, STATUS_LAYER_META, statusLayer, type FrameStatus } from '@/types/pcap';

export function StatusBadge({ status, className = '' }: { status: FrameStatus; className?: string }) {
  const meta = FRAME_STATUS_META[status];
  if (!meta) return null;
  const layer = STATUS_LAYER_META[statusLayer(status)];
  return (
    <span
      className={`inline-flex w-fit items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[10px] font-semibold ${className}`}
      style={{ color: meta.color, background: meta.bg }}
      title={`${layer.label} · ${meta.label}`}
    >
      <span aria-hidden="true" className="text-[11px] font-bold leading-none" style={{ color: layer.glyphColor }}>
        {layer.glyph}
      </span>
      {meta.label}
    </span>
  );
}

/** 只画层形状的小圆点：用于图例、构成分布这类不需要完整类型名的地方 */
export function StatusLayerDot({ status, size = 8 }: { status: FrameStatus; size?: number }) {
  const layer = STATUS_LAYER_META[statusLayer(status)];
  const meta = FRAME_STATUS_META[status];
  return (
    <span
      className="inline-grid shrink-0 place-items-center leading-none"
      style={{ width: size + 4, height: size + 4, fontSize: size + 1, color: layer.glyphColor }}
      title={`${layer.label} · ${meta?.label ?? status}`}
    >
      {layer.glyph}
    </span>
  );
}
