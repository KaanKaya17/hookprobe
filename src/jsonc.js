/**
 * Parse JSON with comments and trailing commas (VS Code / Cursor settings files).
 * Comments are replaced with spaces so string offsets stay valid.
 * @returns {{ value: any, error: string | null }}
 */
export function parseJsonc(text) {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && text[i + 1] === '/') {
      let j = i;
      while (j < n && text[j] !== '\n') j++;
      out += ' '.repeat(j - i);
      i = j;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      const j = end === -1 ? n : end + 2;
      out += text.slice(i, j).replace(/[^\n]/g, ' ');
      i = j;
    } else {
      out += c;
      i++;
    }
  }
  // trailing commas: ", }" / ", ]"
  out = out.replace(/,(\s*[}\]])/g, ' $1');
  try {
    return { value: JSON.parse(out.replace(/^﻿/, '')), error: null };
  } catch (e) {
    return { value: null, error: e.message.split('\n')[0] };
  }
}
