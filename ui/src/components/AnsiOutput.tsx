import React from 'react';

interface AnsiStyle { fg?: string; bg?: string; bold?: boolean; dim?: boolean; italic?: boolean; underline?: boolean; }

const FG: Record<number, string> = {
  30: '#475569', 31: '#f87171', 32: '#4ade80', 33: '#facc15', 34: '#60a5fa', 35: '#c084fc', 36: '#22d3ee', 37: '#e2e8f0',
  90: '#94a3b8', 91: '#fca5a5', 92: '#86efac', 93: '#fde047', 94: '#93c5fd', 95: '#d8b4fe', 96: '#67e8f9', 97: '#ffffff',
};
const BG: Record<number, string> = {
  40: '#0f172a', 41: '#7f1d1d', 42: '#14532d', 43: '#713f12', 44: '#1e3a8a', 45: '#581c87', 46: '#164e63', 47: '#334155',
  100: '#334155', 101: '#b91c1c', 102: '#15803d', 103: '#a16207', 104: '#1d4ed8', 105: '#7e22ce', 106: '#0e7490', 107: '#64748b',
};
// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1b\[([0-9;]*)m/g;

export const stripAnsi = (text: string): string => text.replace(ANSI_RE, '');

function parseAnsiSpans(input: string): { text: string; style: AnsiStyle }[] {
  const spans: { text: string; style: AnsiStyle }[] = [];
  let style: AnsiStyle = {}, last = 0, m: RegExpExecArray | null;
  ANSI_RE.lastIndex = 0;
  while ((m = ANSI_RE.exec(input)) !== null) {
    if (m.index > last) spans.push({ text: input.slice(last, m.index), style: { ...style } });
    for (const c of m[1] ? m[1].split(';').map((n) => Number(n || 0)) : [0]) {
      if (c === 0) style = {};
      else if (c === 1) style.bold = true;
      else if (c === 2) style.dim = true;
      else if (c === 3) style.italic = true;
      else if (c === 4) style.underline = true;
      else if (c === 22) { style.bold = false; style.dim = false; }
      else if (c === 23) style.italic = false;
      else if (c === 24) style.underline = false;
      else if (c === 39) delete style.fg;
      else if (c === 49) delete style.bg;
      else if (FG[c]) style.fg = FG[c];
      else if (BG[c]) style.bg = BG[c];
    }
    last = ANSI_RE.lastIndex;
  }
  if (last < input.length) spans.push({ text: input.slice(last), style: { ...style } });
  return spans;
}

export const AnsiText = React.memo(function AnsiText({ text, className = '' }: { text: string; className?: string }) {
  if (!text.includes('\x1b[')) return <span className={className}>{text}</span>;
  return (
    <span className={className}>
      {parseAnsiSpans(text).map((s, idx) => (
        <span
          key={idx}
          style={{
            color: s.style.fg, backgroundColor: s.style.bg,
            fontWeight: s.style.bold ? 600 : undefined, opacity: s.style.dim ? 0.68 : undefined,
            fontStyle: s.style.italic ? 'italic' : undefined, textDecoration: s.style.underline ? 'underline' : undefined,
          }}
        >
          {s.text}
        </span>
      ))}
    </span>
  );
});
