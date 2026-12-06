export function Sparkline({
  data,
  color = '#10b981',
  height = 36,
  width = 180,
}: {
  data: number[];
  color?: string;
  height?: number;
  width?: number;
}) {
  const safe = data.length >= 2 ? data : [data[0] ?? 0, data[0] ?? 0];
  const min = Math.min(...safe);
  const max = Math.max(...safe);
  const isFlat = max === min;
  const padY = 5;
  const usableH = height - padY * 2;

  if (isFlat) {
    const midY = (height / 2).toFixed(1);
    return (
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full overflow-visible"
        style={{ height }}
        aria-hidden="true"
      >
        <line
          x1="0"
          y1={midY}
          x2={width}
          y2={midY}
          stroke={color}
          strokeOpacity={0.55}
          strokeWidth={1.5}
          strokeDasharray="4 3"
        />
        <circle cx={width - 2} cy={midY} r={2.5} fill={color} />
      </svg>
    );
  }

  const span = max - min;
  const pts = safe.map((v, i) => {
    const x = (i / (safe.length - 1)) * width;
    const y = padY + usableH - ((v - min) / span) * usableH;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const polyline = pts.join(' ');
  const area = `0,${height} ${polyline} ${width},${height}`;
  const lastPt = pts[pts.length - 1].split(',');

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="w-full overflow-visible"
      style={{ height }}
      aria-hidden="true"
    >
      <polygon points={area} fill={color} fillOpacity={0.14} />
      <polyline
        fill="none"
        stroke={color}
        strokeWidth={1.75}
        strokeLinejoin="round"
        strokeLinecap="round"
        points={polyline}
      />
      <circle cx={lastPt[0]} cy={lastPt[1]} r={2.5} fill={color} />
    </svg>
  );
}
