import type { ExposureSeverity, PqcVerdict } from '@quantafeed/core';

let colorEnabled = detectDefaultColor();

function detectDefaultColor(): boolean {
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== '') {
    return false;
  }
  if (process.env.FORCE_COLOR !== undefined && process.env.FORCE_COLOR !== '0') {
    return true;
  }
  return Boolean(process.stdout.isTTY);
}

export function setColorEnabled(enabled: boolean): void {
  colorEnabled = enabled;
}

export function isColorEnabled(): boolean {
  return colorEnabled;
}

const ANSI_ESCAPE_RE = /\x1B\[[0-9;]*m/g;

/**
 * Last line of defence before writing to the terminal: keeps our own SGR colour
 * codes (ESC [ … m), newlines and tabs, and drops every other control character —
 * so remote-supplied text (cert fields, banners, repo paths) cannot move the cursor,
 * retitle the window, emit OSC hyperlinks, or clear the screen.
 */
export function sanitizeTerminalOutput(text: string): string {
  return text
    .replace(/\x1B(?!\[[0-9;]*m)/g, '')
    .replace(/[\u0000-\u0008\u000B-\u001A\u001C-\u001F\u007F-\u009F]/g, '');
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, '');
}

export function visibleLength(text: string): number {
  return stripAnsi(text).length;
}

function wrap(code: string, text: string): string {
  if (!colorEnabled) return text;
  return `\x1B[${code}m${text}\x1B[0m`;
}

export const style = {
  bold: (s: string) => wrap('1', s),
  dim: (s: string) => wrap('2', s),
  italic: (s: string) => wrap('3', s),
  red: (s: string) => wrap('31', s),
  green: (s: string) => wrap('32', s),
  yellow: (s: string) => wrap('33', s),
  blue: (s: string) => wrap('34', s),
  cyan: (s: string) => wrap('36', s),
  gray: (s: string) => wrap('90', s),
  boldRed: (s: string) => wrap('1;31', s),
  boldGreen: (s: string) => wrap('1;32', s),
  boldYellow: (s: string) => wrap('1;33', s),
  boldCyan: (s: string) => wrap('1;36', s),
  boldBlue: (s: string) => wrap('1;34', s),
  bgRed: (s: string) => wrap('1;97;41', s),
  bgGreen: (s: string) => wrap('1;97;42', s),
  bgCyan: (s: string) => wrap('1;97;46', s),
  bgYellow: (s: string) => wrap('1;30;43', s),
};

export function verdictShortLabel(verdict: PqcVerdict): string {
  switch (verdict) {
    case 'CNSA_2_READY':
      return 'CNSA 2.0 READY';
    case 'RFC_10024_HYBRID':
      return 'RFC 10024 HYBRID';
    case 'CNSA_1_INTERIM':
      return 'CNSA 1.0 INTERIM';
    case 'PP_26_4956_EXPOSED':
      return 'PP-26-4956 EXPOSED';
    case 'INCONCLUSIVE':
      return 'INCONCLUSIVE';
  }
}

export function formatVerdict(verdict: PqcVerdict): string {
  const label = verdictShortLabel(verdict);
  switch (verdict) {
    case 'CNSA_2_READY':
      return style.boldGreen(label);
    case 'RFC_10024_HYBRID':
      return style.boldCyan(label);
    case 'CNSA_1_INTERIM':
      return style.boldYellow(label);
    case 'PP_26_4956_EXPOSED':
      return style.boldRed(label);
    case 'INCONCLUSIVE':
      return style.gray(label);
  }
}

export function formatSeverity(severity: ExposureSeverity): string {
  switch (severity) {
    case 'critical':
      return style.boldRed('CRITICAL');
    case 'high':
      return style.red('HIGH');
    case 'medium':
      return style.yellow('MEDIUM');
    case 'info':
      return style.cyan('INFO');
    case 'pass':
      return style.green('PASS');
  }
}

export function truncateVisible(text: string, maxWidth: number): string {
  if (maxWidth <= 0) return '';
  const plain = stripAnsi(text);
  if (plain.length <= maxWidth) return text;
  if (maxWidth === 1) return '…';

  // Preserve ANSI styling if text is single-styled or fall back to plain truncation.
  if (plain === text) {
    return `${plain.slice(0, maxWidth - 1)}…`;
  }

  let visible = 0;
  let result = '';
  let i = 0;
  const target = maxWidth - 1;
  while (i < text.length && visible < target) {
    if (text[i] === '\x1B' && text[i + 1] === '[') {
      const end = text.indexOf('m', i);
      if (end !== -1) {
        result += text.slice(i, end + 1);
        i = end + 1;
        continue;
      }
    }
    result += text[i];
    visible += 1;
    i += 1;
  }
  return colorEnabled ? `${result}…\x1B[0m` : `${result}…`;
}

export function padVisible(text: string, width: number, align: 'left' | 'right' = 'left'): string {
  const truncated = visibleLength(text) > width ? truncateVisible(text, width) : text;
  const pad = Math.max(0, width - visibleLength(truncated));
  return align === 'right' ? `${' '.repeat(pad)}${truncated}` : `${truncated}${' '.repeat(pad)}`;
}

export interface TableColumn {
  header: string;
  maxWidth?: number;
  align?: 'left' | 'right';
}

export function renderBoxTable(columns: TableColumn[], rows: string[][]): string {
  const colWidths = columns.map((col, idx) => {
    let width = visibleLength(col.header);
    for (const row of rows) {
      const cell = row[idx] ?? '';
      width = Math.max(width, visibleLength(cell));
    }
    if (col.maxWidth !== undefined) {
      width = Math.min(width, col.maxWidth);
    }
    return Math.max(width, 3);
  });

  const hr = (left: string, mid: string, right: string) =>
    style.dim(left + colWidths.map((w) => '─'.repeat(w + 2)).join(mid) + right);

  const lines: string[] = [];
  lines.push(hr('┌', '┬', '┐'));

  const headerCells = columns.map((col, idx) =>
    style.bold(padVisible(col.header, colWidths[idx]!, col.align ?? 'left')),
  );
  lines.push(`${style.dim('│')} ${headerCells.join(` ${style.dim('│')} `)} ${style.dim('│')}`);
  lines.push(hr('├', '┼', '┤'));

  if (rows.length === 0) {
    const innerWidth =
      colWidths.reduce((sum, w) => sum + w, 0) + (colWidths.length - 1) * 3;
    lines.push(
      `${style.dim('│')} ${style.dim(padVisible('(none)', innerWidth))} ${style.dim('│')}`,
    );
  } else {
    for (const row of rows) {
      const cells = columns.map((col, idx) =>
        padVisible(row[idx] ?? '', colWidths[idx]!, col.align ?? 'left'),
      );
      lines.push(`${style.dim('│')} ${cells.join(` ${style.dim('│')} `)} ${style.dim('│')}`);
    }
  }

  lines.push(hr('└', '┴', '┘'));
  return lines.join('\n');
}

export function renderBox(lines: string[], minWidth = 76): string {
  const maxLineWidth = Math.max(
    minWidth,
    ...lines.map((line) => visibleLength(line)),
  );
  const top = style.dim(`┌${'─'.repeat(maxLineWidth + 2)}┐`);
  const bottom = style.dim(`└${'─'.repeat(maxLineWidth + 2)}┘`);
  const body = lines.map(
    (line) => `${style.dim('│')} ${padVisible(line, maxLineWidth)} ${style.dim('│')}`,
  );
  return [top, ...body, bottom].join('\n');
}
