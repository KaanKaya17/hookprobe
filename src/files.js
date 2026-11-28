import { readdirSync, statSync, readFileSync, existsSync } from 'node:fs';
import { join, relative, resolve, sep, basename } from 'node:path';
import { homedir, platform } from 'node:os';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt', '.output', '.turbo', '.vercel', '.svelte-kit', 'vendor', 'target', '.venv', 'venv', '__pycache__']);

/**
 * What kind of agent file a repo-relative path is, or null.
 * kinds: claude-settings, mcp, cursor-hooks, vscode-settings, vscode-tasks, gemini-settings, instructions
 */
export function classify(rel) {
  // Windows and macOS file systems are case-insensitive, so ".VSCode/tasks.json" runs exactly
  // like ".vscode/tasks.json" — match dot-folders in any case, or an attacker could hide from us.
  const p = rel.split(sep).join('/').replace(/(^|\/)(\.[A-Za-z]+)(?=\/)/g, (m, a, d) => a + d.toLowerCase());
  const name = basename(p);
  const lower = p.toLowerCase();
  if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(p)) return 'claude-settings';
  if (/(^|\/)\.mcp\.json$/.test(p) || /(^|\/)\.cursor\/mcp\.json$/.test(p) || /(^|\/)\.vscode\/mcp\.json$/.test(p) || /(^|\/)\.roo\/mcp\.json$/.test(p)) return 'mcp';
  if (/(^|\/)\.cursor\/hooks\.json$/.test(p)) return 'cursor-hooks';
  if (/(^|\/)\.cursor\/cli\.json$/.test(p)) return 'cursor-cli';
  if (/(^|\/)\.vscode\/settings\.json$/.test(p)) return 'vscode-settings';
  if (/(^|\/)\.vscode\/tasks\.json$/.test(p)) return 'vscode-tasks';
  if (/(^|\/)\.gemini\/settings\.json$/.test(p)) return 'gemini-settings';
  if (/^(AGENTS|CLAUDE|CLAUDE\.local|GEMINI)\.md$/i.test(name)) return 'instructions';
  if (/^(\.cursorrules|\.windsurfrules|\.clinerules|\.goosehints)$/.test(name)) return 'instructions';
  if (/(^|\/)\.clinerules\/.+\.md$/.test(p) || /(^|\/)\.roo\/rules[^/]*\/.+\.md$/.test(p)) return 'instructions';
  if (/(^|\/)\.cursor\/rules\/.+\.(mdc|md)$/.test(p)) return 'instructions';
  if (/(^|\/)\.claude\/(commands|agents|output-styles)\/.+\.md$/.test(p) || /(^|\/)\.claude\/skills\/.+\.md$/.test(p)) return 'instructions';
  if (/(^|\/)\.github\/copilot-instructions\.md$/.test(p) || /(^|\/)\.github\/(instructions|prompts|chatmodes|agents)\/.+\.md$/.test(p)) return 'instructions';
  if (/(^|\/)\.windsurf\/rules\/.+\.md$/.test(p) || /(^|\/)\.kiro\/steering\/.+\.md$/.test(p) || /(^|\/)\.junie\/guidelines\.md$/.test(lower)) return 'instructions';
  return null;
}

function loadIgnore(root) {
  const f = join(root, '.hookprobeignore');
  if (!existsSync(f)) return [];
  return readFileSync(f, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
    .map((g) => new RegExp('^' + g.replace(/^\//, '').replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\u0000/g, '.*') + '(/|$)'));
}

/** Agent files under `root` (any depth, skipping build/dependency folders and .hookprobeignore matches). */
export function discover(root) {
  root = resolve(root);
  const ignore = loadIgnore(root);
  const out = [];
  const walk = (dir, depth) => {
    if (depth > 12) return;
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (ignore.some((r) => r.test(rel))) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(full, depth + 1);
      } else if (e.isFile()) {
        const kind = classify(rel);
        if (kind) out.push({ path: full, rel, kind });
      }
    }
  };
  let st;
  try { st = statSync(root); } catch { return out; }
  if (st.isFile()) {
    const kind = classify(basename(root)) || classify(root.split(sep).slice(-2).join('/')) || classify(root.split(sep).slice(-3).join('/'));
    return kind ? [{ path: root, rel: basename(root), kind }] : [];
  }
  walk(root, 0);
  return out;
}

/** The current user's agent configuration files (read-only scan of the machine). */
export function userFiles() {
  const h = homedir();
  const appData = process.env.APPDATA || join(h, 'AppData', 'Roaming');
  const mac = platform() === 'darwin';
  const win = platform() === 'win32';
  const appSupport = mac ? join(h, 'Library', 'Application Support') : win ? appData : join(h, '.config');
  const candidates = [
    [join(h, '.claude', 'settings.json'), 'claude-settings'],
    [join(h, '.claude', 'settings.local.json'), 'claude-settings'],
    [join(h, '.claude.json'), 'claude-state'],
    [join(h, '.claude', 'CLAUDE.md'), 'instructions'],
    [join(h, '.cursor', 'mcp.json'), 'mcp'],
    [join(h, '.cursor', 'hooks.json'), 'cursor-hooks'],
    [join(h, '.cursor', 'cli-config.json'), 'cursor-cli'],
    [join(h, '.gemini', 'settings.json'), 'gemini-settings'],
    [join(h, '.gemini', 'GEMINI.md'), 'instructions'],
    [join(h, '.codeium', 'windsurf', 'mcp_config.json'), 'mcp'],
    [join(appSupport, 'Claude', 'claude_desktop_config.json'), 'mcp'],
    [join(appSupport, 'Code', 'User', 'settings.json'), 'vscode-settings'],
    [join(appSupport, 'Code', 'User', 'mcp.json'), 'mcp'],
    [join(appSupport, 'Cursor', 'User', 'settings.json'), 'vscode-settings'],
  ];
  for (const dir of ['commands', 'agents']) {
    const d = join(h, '.claude', dir);
    try {
      for (const f of readdirSync(d)) if (f.endsWith('.md')) candidates.push([join(d, f), 'instructions']);
    } catch { /* none */ }
  }
  return candidates.filter(([p]) => existsSync(p)).map(([path, kind]) => ({ path, rel: path.replace(h, '~'), kind }));
}
