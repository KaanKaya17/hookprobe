import { parseArgs } from 'node:util';
import { readFileSync, existsSync, writeFileSync, appendFileSync, realpathSync } from 'node:fs';
import { resolve, dirname, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { discover, userFiles } from './files.js';
import { scanFiles } from './scan.js';
import { formatPretty, formatJson, formatSarif, formatGithub } from './report.js';

const VERSION = JSON.parse(readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), '../package.json'), 'utf8')).version;

const HELP = `hookprobe ${VERSION}
Check what a repository makes your AI coding agent do: hooks that run code,
allow-all permissions, redirected API traffic, unpinned MCP servers, hidden
instructions and secrets in Claude Code, Cursor, VS Code/Copilot, Gemini,
Windsurf and Cline config files.

Usage
  hookprobe [folder]           scan a repository (default: current folder)
  hookprobe --user             scan your own agent config (~/.claude, Cursor, VS Code, Claude Desktop…)
  hookprobe --base <ref>       only agent files changed since <ref> (for pull requests)
  hookprobe guard              Claude Code PreToolUse hook: block risky writes to agent config (reads stdin)
  hookprobe init [--dry-run]   add that guard to .claude/settings.json

Options
  --json           machine-readable output
  --sarif          SARIF 2.1.0 (GitHub code scanning)
  --sarif-file F   also write SARIF to file F
  --github         GitHub Actions annotations (+ job summary)
  --offline        skip npm checks of MCP server packages
  --strict         exit 1 on warnings too
  --verbose        also show info messages
  -h, --help       show this help
  -v, --version    show version

Tip: run it on a repository BEFORE opening it with an AI agent:
  git clone <url> repo && npx hookprobe repo

Exit codes: 0 clean, 1 problems found, 2 usage or internal error.
`;

export async function main(argv) {
  let args;
  try {
    args = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        json: { type: 'boolean' },
        sarif: { type: 'boolean' },
        'sarif-file': { type: 'string' },
        github: { type: 'boolean' },
        offline: { type: 'boolean' },
        strict: { type: 'boolean' },
        verbose: { type: 'boolean' },
        user: { type: 'boolean' },
        base: { type: 'string' },
        'dry-run': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });
  } catch (e) {
    process.stderr.write(`${e.message}\n\n${HELP}`);
    return 2;
  }
  const { values: o, positionals } = args;
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) { process.stdout.write(`${VERSION}\n`); return 0; }
  if (positionals[0] === 'guard') return (await import('./guard.js')).runGuard();
  if (positionals[0] === 'init') return (await import('./init.js')).runInit(o);

  let files;
  let target;
  if (o.user) {
    files = userFiles().map((f) => ({ ...f, mode: 'user' }));
    target = 'your user configuration';
  } else {
    const root = resolve(positionals[0] || '.');
    if (!existsSync(root)) { process.stderr.write(`Not found: ${positionals[0]}\n`); return 2; }
    files = discover(root).map((f) => ({ ...f, mode: 'repo' }));
    target = (relative(process.cwd(), root) || '.').split(sep).join('/');
    if (o.base) {
      // Compare real paths: git reports /private/var/… on macOS and long names on Windows,
      // while the folder we were given may be a symlink or an 8.3 short path.
      const real = (p) => { try { return realpathSync.native(p); } catch { return resolve(p); } };
      let changed;
      try {
        const top = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: root, encoding: 'utf8' }).trim();
        changed = new Set(execFileSync('git', ['diff', '--name-only', '--diff-filter=ACMR', `${o.base}...HEAD`], { cwd: root, encoding: 'utf8' })
          .split('\n').filter(Boolean).map((p) => real(resolve(top, p))));
      } catch (e) {
        process.stderr.write(`--base needs a git repository and a valid ref (${e.message.split('\n')[0]})\n`);
        return 2;
      }
      files = files.filter((f) => changed.has(real(f.path)));
    }
  }

  const result = await scanFiles(files, { offline: o.offline });
  let out;
  if (o.github) {
    const gh = formatGithub(result, { version: VERSION });
    out = gh.text;
    if (process.env.GITHUB_STEP_SUMMARY) {
      try { appendFileSync(process.env.GITHUB_STEP_SUMMARY, gh.summary + '\n'); } catch { /* not in Actions */ }
    }
  } else if (o.sarif) out = formatSarif(result, { version: VERSION });
  else if (o.json) out = formatJson(result, { version: VERSION });
  else out = formatPretty(result, { verbose: o.verbose, version: VERSION, target });
  process.stdout.write(out + '\n');
  if (o['sarif-file']) writeFileSync(o['sarif-file'], formatSarif(result, { version: VERSION }) + '\n');

  const errors = result.findings.some((f) => f.severity === 'error');
  const warnings = result.findings.some((f) => f.severity === 'warning');
  return errors || (o.strict && warnings) ? 1 : 0;
}
