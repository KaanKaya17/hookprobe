import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { parseJsonc } from './jsonc.js';

const GUARD = 'npx -y hookprobe guard';

/**
 * `hookprobe init [--dry-run]`: add the PreToolUse guard to .claude/settings.json
 * (merged; existing settings kept; a file with comments is left alone).
 */
export function runInit(o = {}) {
  const path = join(process.cwd(), '.claude', 'settings.json');
  let json = {};
  if (existsSync(path)) {
    const text = readFileSync(path, 'utf8');
    try {
      json = text.trim() ? JSON.parse(text) : {};
    } catch {
      const loose = parseJsonc(text);
      const has = loose.value && JSON.stringify(loose.value).includes('hookprobe guard');
      process.stdout.write(has
        ? '✔ .claude/settings.json: already set up\n'
        : `✖ .claude/settings.json has comments or is not valid JSON, so it was left unchanged. Add this under "hooks":\n${JSON.stringify({ PreToolUse: [hookEntry()] }, null, 2)}\n`);
      return has ? 0 : 1;
    }
  }
  json.hooks ??= {};
  json.hooks.PreToolUse ??= [];
  if (json.hooks.PreToolUse.some((m) => (m.hooks || []).some((h) => String(h.command || '').includes('hookprobe')))) {
    process.stdout.write('✔ .claude/settings.json: already set up\n');
    return 0;
  }
  json.hooks.PreToolUse.push(hookEntry());
  if (!o['dry-run']) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(json, null, 2) + '\n');
  }
  process.stdout.write(`${o['dry-run'] ? '•' : '✔'} .claude/settings.json: ${o['dry-run'] ? 'would add' : 'added'} a PreToolUse guard — Claude Code can no longer write risky hooks, permissions or hidden instructions into its own config.\n`);
  if (o['dry-run']) process.stdout.write('\nDry run: nothing was written.\n');
  return 0;
}

const hookEntry = () => ({ matcher: 'Write|Edit|MultiEdit', hooks: [{ type: 'command', command: GUARD, timeout: 30 }] });
