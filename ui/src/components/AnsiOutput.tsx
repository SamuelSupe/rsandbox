import React from 'react';

interface AnsiStyle {
  fg?: string;
  bg?: string;
  bold?: boolean;
  dim?: boolean;
  italic?: boolean;
  underline?: boolean;
}

const FG_COLORS: Record<number, string> = {
  30: '#475569',
  31: '#f87171',
  32: '#4ade80',
  33: '#facc15',
  34: '#60a5fa',
  35: '#c084fc',
  36: '#22d3ee',
  37: '#e2e8f0',
  90: '#94a3b8',
  91: '#fca5a5',
  92: '#86efac',
  93: '#fde047',
  94: '#93c5fd',
  95: '#d8b4fe',
  96: '#67e8f9',
  97: '#ffffff',
};

const BG_COLORS: Record<number, string> = {
  40: '#0f172a',
  41: '#7f1d1d',
  42: '#14532d',
  43: '#713f12',
  44: '#1e3a8a',
  45: '#581c87',
  46: '#164e63',
  47: '#334155',
  100: '#334155',
  101: '#b91c1c',
  102: '#15803d',
  103: '#a16207',
  104: '#1d4ed8',
  105: '#7e22ce',
  106: '#0e7490',
  107: '#64748b',
};

// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\x1b\[([0-9;]*)m/g;

export function stripAnsi(text: string): string {
  return text.replace(ANSI_REGEX, '');
}

interface AnsiSpan {
  text: string;
  style: AnsiStyle;
}

function parseAnsiSpans(input: string): AnsiSpan[] {
  const spans: AnsiSpan[] = [];
  let style: AnsiStyle = {};
  let lastIndex = 0;
  ANSI_REGEX.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = ANSI_REGEX.exec(input)) !== null) {
    if (match.index > lastIndex) {
      spans.push({ text: input.slice(lastIndex, match.index), style: { ...style } });
    }
    const rawCodes = match[1];
    const codes = rawCodes ? rawCodes.split(';').map((n) => Number(n || 0)) : [0];
    for (const c of codes) {
      if (c === 0) {
        style = {};
      } else if (c === 1) {
        style.bold = true;
      } else if (c === 2) {
        style.dim = true;
      } else if (c === 3) {
        style.italic = true;
      } else if (c === 4) {
        style.underline = true;
      } else if (c === 22) {
        style.bold = false;
        style.dim = false;
      } else if (c === 23) {
        style.italic = false;
      } else if (c === 24) {
        style.underline = false;
      } else if (c === 39) {
        delete style.fg;
      } else if (c === 49) {
        delete style.bg;
      } else if (FG_COLORS[c]) {
        style.fg = FG_COLORS[c];
      } else if (BG_COLORS[c]) {
        style.bg = BG_COLORS[c];
      }
    }
    lastIndex = ANSI_REGEX.lastIndex;
  }

  if (lastIndex < input.length) {
    spans.push({ text: input.slice(lastIndex), style: { ...style } });
  }
  return spans;
}

export const AnsiText = React.memo(function AnsiText({
  text,
  className = '',
}: {
  text: string;
  className?: string;
}) {
  if (!text.includes('\x1b[')) {
    return <span className={className}>{text}</span>;
  }
  const spans = parseAnsiSpans(text);
  return (
    <span className={className}>
      {spans.map((s, idx) => {
        const inline: React.CSSProperties = {};
        if (s.style.fg) inline.color = s.style.fg;
        if (s.style.bg) inline.backgroundColor = s.style.bg;
        if (s.style.bold) inline.fontWeight = 600;
        if (s.style.dim) inline.opacity = 0.68;
        if (s.style.italic) inline.fontStyle = 'italic';
        if (s.style.underline) inline.textDecoration = 'underline';
        return (
          <span key={idx} style={inline}>
            {s.text}
          </span>
        );
      })}
    </span>
  );
});
