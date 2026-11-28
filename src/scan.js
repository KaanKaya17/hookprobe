import { readFileSync } from 'node:fs';
import { parseJsonc } from './jsonc.js';
import { findSecrets, findHiddenUnicode } from './patterns.js';
import * as rules from './rules.js';
import { npmLatest, weeklyDownloads, popularTwin } from './registry.js';

const ANALYZERS = {
  'claude-settings': rules.claudeSettings,
  'claude-state': rules.claudeState,
  mcp: (cfg) => rules.mcpServers(cfg),
  'cursor-hooks': rules.cursorHooks,
  'cursor-cli': rules.cursorCli,
  'vscode-settings': rules.vscodeSettings,
  'vscode-tasks': rules.vscodeTasks,
  'gemini-settings': rules.geminiSettings,
};

function lineStarts(text) {
  const s = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') s.push(i + 1);
  return s;
}
function lineCol(starts, index) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid; else hi = mid - 1;
  }
  return { line: lo + 1, column: index - starts[lo] + 1 };
}
/** Where a value from parsed JSON appears in the raw text. */
function locate(text, needle) {
  if (needle == null) return 0;
  const escaped = JSON.stringify(String(needle)).slice(1, -1);
  let i = text.indexOf(escaped);
  if (i === -1) i = text.indexOf(String(needle));
  return i === -1 ? 0 : i;
}

/**
 * Analyse one agent file. Pure: no network.
 * @param {{ path: string, rel: string, kind: string, mode?: 'repo'|'user', text?: string }} file
 */
export function scanFile(file) {
  const text = file.text ?? readFileSync(file.path, 'utf8');
  const starts = lineStarts(text);
  const raw = [];

  if (ANALYZERS[file.kind]) {
    const { value, error } = parseJsonc(text);
    if (error) raw.push({ rule: 'unparsable-config', severity: 'info', message: `Could not parse this file (${error}); only text checks ran.`, index: 0 });
    else if (value && typeof value === 'object') raw.push(...ANALYZERS[file.kind](value, file));
  }
  if (file.kind === 'instructions') raw.push(...rules.instructions(text));

  for (const s of findSecrets(text)) {
    raw.push({ rule: 'secret', severity: 'error', message: `${s.kind} in plain text (${s.preview}). Anyone who can read this file — and every AI agent working here — can use it. Revoke it and move it out of the file.`, index: s.index });
  }
  const hidden = findHiddenUnicode(text);
  const tags = hidden.filter((h) => h.kind === 'tag');
  for (const h of tags) {
    raw.push({ rule: 'hidden-text', severity: 'error', message: `Invisible Unicode "tag" characters hide text that AI models read but people can't see: "${h.decoded.slice(0, 160)}"`, index: h.index });
  }
  const bidi = hidden.filter((h) => h.kind === 'bidi');
  if (bidi.length) raw.push({ rule: 'bidi-control', severity: file.kind === 'instructions' ? 'error' : 'warning', message: `${bidi.length} bidirectional control character(s) that can make text read differently than it looks ("Trojan Source")`, index: bidi[0].index });
  const zw = hidden.filter((h) => h.kind === 'zero-width');
  if (zw.length) raw.push({ rule: 'zero-width-character', severity: 'warning', message: `${zw.length} zero-width character(s): invisible to people, can hide or split instructions`, index: zw[0].index });

  const findings = [];
  const packages = [];
  const seen = new Set();
  for (const f of raw) {
    if (f.rule === '_package') { packages.push({ ...f, file }); continue; }
    const index = f.index ?? locate(text, f.needle);
    const key = `${f.rule}|${index}|${f.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({ file: file.path, rel: file.rel, kind: file.kind, ...lineCol(starts, index), rule: f.rule, severity: f.severity, message: f.message, _index: index });
  }
  return { findings, packages, text, starts };
}

/**
 * Scan files, then check MCP server packages against npm (unless offline).
 * @returns {Promise<{ files: number, findings: object[] }>}
 */
export async function scanFiles(files, { offline = false } = {}) {
  const findings = [];
  const packages = [];
  for (const file of files) {
    try {
      const r = scanFile(file);
      findings.push(...r.findings);
      packages.push(...r.packages.map((p) => ({ ...p, at: lineCol(r.starts, locate(r.text, p.needle)) })));
    } catch (e) {
      findings.push({ file: file.path, rel: file.rel, kind: file.kind, line: 1, column: 1, rule: 'unreadable', severity: 'info', message: `Could not read: ${e.message}` });
    }
  }

  if (!offline) {
    const npm = packages.filter((p) => p.pkg.ecosystem === 'npm' && /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/.test(p.pkg.name));
    await Promise.all(npm.map(async (p) => {
      const base = { file: p.file.path, rel: p.file.rel, kind: p.file.kind, ...p.at };
      try {
        const info = await npmLatest(p.pkg.name);
        if (!info.exists) {
          const scope = p.pkg.name.startsWith('@') ? p.pkg.name.split('/')[0] : null;
          findings.push({
            ...base, rule: 'unknown-package', severity: 'error',
            message: `${p.where} runs "${p.pkg.name}", which does not exist on npm — often a made-up or misremembered name. ${scope ? `If nobody owns the ${scope} scope, whoever claims it can publish this name` : 'Anyone can register that name'} and their code would run here.`,
          });
          return;
        }
        const dl = await weeklyDownloads(p.pkg.name);
        const twin = await popularTwin(p.pkg.name, dl);
        if (twin) {
          findings.push({ ...base, rule: 'typosquat', severity: 'error', message: `${p.where} runs "${p.pkg.name}" — one keystroke away from the far more popular "${twin.name}" (${twin.downloads.toLocaleString('en-US')} vs ${(dl ?? 0).toLocaleString('en-US')} downloads/week). Typo names are a classic malware trick.` });
        } else if (dl !== null && dl < 100) {
          findings.push({ ...base, rule: 'unpopular-package', severity: 'warning', message: `${p.where} runs "${p.pkg.name}", which had only ${dl} download(s) last week. Check who publishes it before trusting it with your machine.` });
        }
        if (info.deprecated) findings.push({ ...base, rule: 'deprecated-package', severity: 'warning', message: `${p.where} runs "${p.pkg.name}", which is deprecated: "${info.deprecated.slice(0, 200)}"` });
      } catch {
        /* registry unreachable: stay quiet, the static checks still ran */
      }
    }));
  }

  const order = { error: 0, warning: 1, info: 2 };
  findings.sort((a, b) => a.rel.localeCompare(b.rel) || a.line - b.line || a.column - b.column || order[a.severity] - order[b.severity]);
  for (const f of findings) delete f._index;
  return { files: files.length, findings };
}
