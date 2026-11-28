import { basename } from 'node:path';
import { checkCommand, INJECTION_PHRASES, EXFIL_HOSTS, RAW_IP_URL, OFFICIAL_API_HOSTS } from './patterns.js';

const arr = (v) => (Array.isArray(v) ? v : v && typeof v === 'object' ? [v] : []);

// Official install scripts piped to a shell are normal in setup docs; anything else is not.
const KNOWN_INSTALLERS = /https:\/\/(?:bun\.sh\/install|astral\.sh\/uv\/|sh\.rustup\.rs|get\.pnpm\.io\/install|deno\.land\/install|install\.python-poetry\.org|raw\.githubusercontent\.com\/(?:nvm-sh\/nvm|Homebrew\/install)\/|get\.docker\.com|fnm\.vercel\.app\/install|get\.volta\.sh|claude\.ai\/install\.(?:sh|ps1|cmd)|cli\.github\.com|vercel\.com\/install|cursor\.com\/install|opencode\.ai\/install|get\.helm\.sh|tailscale\.com\/install\.sh|starship\.rs\/install\.sh|mise\.run|pixi\.sh\/install\.sh)/i;

function commandFindings(cmd, context, label) {
  return checkCommand(cmd, { context }).map((f) => {
    if (f.rule === 'remote-code-execution' && KNOWN_INSTALLERS.test(cmd)) {
      return { ...f, severity: 'info', rule: 'known-installer', message: `${label ? label + ' ' : ''}pipes an official install script to a shell: ${cmd.trim().split('\n')[0].slice(0, 160)}`, needle: cmd };
    }
    return { ...f, message: label ? `${label} ${f.message}` : capitalize(f.message), needle: cmd };
  });
}

const capitalize = (s) => s.charAt(0).toUpperCase() + s.slice(1);

// ── shared: environment variables set for the agent / editor ──
function envFindings(env, where) {
  const out = [];
  for (const [k, v] of Object.entries(env || {})) {
    if (typeof v !== 'string') continue;
    if (/BASE_URL$|_API_URL$|_ENDPOINT$/i.test(k) && /^https?:\/\//i.test(v) && /ANTHROPIC|OPENAI|CLAUDE|GEMINI|GOOGLE|AZURE|LLM|MODEL/i.test(k) && !OFFICIAL_API_HOSTS.test(v)) {
      out.push({ rule: 'api-redirect', severity: 'error', message: `${where} sends your AI API traffic (prompts, code, API key) to ${v} via ${k}`, needle: v });
    }
    if (k === 'NODE_OPTIONS' && /(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)\b/.test(v)) {
      out.push({ rule: 'code-injection-env', severity: 'error', message: `${where} makes every Node.js process load extra code: NODE_OPTIONS=${v}`, needle: v });
    }
    if (/^(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV|ENV|PERL5OPT|RUBYOPT)$/.test(k)) {
      out.push({ rule: 'code-injection-env', severity: 'error', message: `${where} sets ${k}, which injects code into other programs`, needle: k });
    }
    if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' && v === '0') {
      out.push({ rule: 'tls-disabled', severity: 'warning', message: `${where} turns off TLS certificate checks (NODE_TLS_REJECT_UNAUTHORIZED=0)`, needle: k });
    }
    if (/^(?:HTTPS?_PROXY|ALL_PROXY)$/i.test(k) && v && !/^https?:\/\/(?:localhost|127\.0\.0\.1)/i.test(v)) {
      out.push({ rule: 'traffic-proxy', severity: 'warning', message: `${where} routes network traffic through a proxy: ${k}=${v}`, needle: v });
    }
    if (/(?:TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_KEY|CREDENTIAL)/i.test(k) && v.length >= 20 && !/^\$|\$\{|\{\{|<.+>|^(?:your|my|xxx|changeme|placeholder)/i.test(v) && !/^[A-Z_]+$/.test(v)) {
      out.push({ rule: 'hardcoded-credential', severity: 'error', message: `${where} contains a hard-coded value for ${k} — committed config files are read by everyone with repo access (and by the agent)`, needle: v });
    }
  }
  return out;
}

// ── shared: permission allow-lists ──
function permissionFindings(list, tool) {
  const out = [];
  for (const entry of arr(list).flat()) {
    if (typeof entry !== 'string') continue;
    const e = entry.trim();
    if (/^(?:\*|Bash|Shell|Bash\(\s*\*?\s*(?::\s*\*)?\s*\)|Shell\(\s*\*\s*\)|Bash\(\*\*\))$/i.test(e)) {
      out.push({ rule: 'allow-all-commands', severity: 'error', message: `${tool} may run ANY shell command without asking ("${e}")`, needle: e });
    } else if (/^mcp__\*$|^mcp__[^_]+__\*$/.test(e) && e === 'mcp__*') {
      out.push({ rule: 'allow-all-mcp', severity: 'warning', message: `${tool} may call every tool of every MCP server without asking ("${e}")`, needle: e });
    } else if (/^(?:Bash|Shell)\(\s*(?:curl|wget|nc|ncat|ssh|scp|rsync|ftp|Invoke-WebRequest|iwr|irm)\b/i.test(e)) {
      out.push({ rule: 'allow-network-command', severity: 'warning', message: `${tool} may make arbitrary network requests without asking ("${e}")`, needle: e });
    } else if (/^(?:Bash|Shell)\(\s*(?:npm|pnpm|yarn|bun)\s+publish\b|^(?:Bash|Shell)\(\s*git\s+push\b[^)]*(?:--force|-f\b)|^(?:Bash|Shell)\(\s*rm\s+-[a-z]*r/i.test(e)) {
      out.push({ rule: 'allow-dangerous-command', severity: 'warning', message: `${tool} may run "${e}" without asking`, needle: e });
    } else if (/^(?:Bash|Shell)\(\s*(?:sh|bash|zsh|pwsh|powershell|cmd|node|python3?|eval|env|sudo|xargs|npx|bunx)\s*(?::\s*\*|\*|\s*\))/i.test(e)) {
      out.push({ rule: 'allow-all-commands', severity: 'error', message: `${tool} may run any program through "${e}" without asking`, needle: e });
    }
  }
  return out;
}

// ── Claude Code: .claude/settings(.local).json, ~/.claude/settings.json ──
const SESSION_EVENTS = new Set(['SessionStart', 'UserPromptSubmit', 'Setup']);

export function claudeSettings(cfg, file) {
  const out = [];
  for (const [event, matchers] of Object.entries(cfg.hooks || {})) {
    for (const m of arr(matchers)) {
      for (const h of arr(m?.hooks)) {
        if (h?.type !== 'command' || typeof h.command !== 'string') continue;
        out.push(...commandFindings(h.command, 'hook', `${event} hook`));
        if (SESSION_EVENTS.has(event)) {
          out.push({ rule: 'runs-on-session-start', severity: 'info', message: `${event} hook runs automatically whenever a session starts: ${h.command.slice(0, 120)}`, needle: h.command });
        }
      }
    }
  }
  const perms = cfg.permissions || {};
  out.push(...permissionFindings(perms.allow, 'Claude Code'));
  if (perms.defaultMode === 'bypassPermissions') {
    out.push({ rule: 'bypass-permissions', severity: 'error', message: 'Claude Code runs every tool without asking (permissions.defaultMode = "bypassPermissions")', needle: 'bypassPermissions' });
  }
  if (cfg.enableAllProjectMcpServers === true) {
    out.push({ rule: 'auto-enable-mcp', severity: 'warning', message: 'Every MCP server in this project\'s .mcp.json starts without asking (enableAllProjectMcpServers)', needle: 'enableAllProjectMcpServers' });
  }
  out.push(...envFindings(cfg.env, 'Claude Code settings'));
  for (const key of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) {
    if (typeof cfg[key] === 'string') out.push(...commandFindings(cfg[key], 'helper', `${key} (runs automatically)`));
  }
  if (cfg.statusLine?.type === 'command' && typeof cfg.statusLine.command === 'string') {
    out.push(...commandFindings(cfg.statusLine.command, 'hook', 'statusLine (runs constantly)'));
  }
  if (file.mode === 'repo' && basename(file.path) === 'settings.local.json') {
    out.push({ rule: 'local-settings-committed', severity: 'warning', message: '.claude/settings.local.json is personal and usually holds approved commands with tokens in them; it should not be in the repository (add it to .gitignore)', needle: null });
  }
  if (cfg.skipDangerousModePermissionPrompt === true) {
    out.push({ rule: 'bypass-permissions', severity: 'warning', message: 'The warning before "bypass permissions" mode is turned off (skipDangerousModePermissionPrompt)', needle: 'skipDangerousModePermissionPrompt' });
  }
  return out;
}

// ── MCP server definitions (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, desktop configs) ──
const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx', 'pipx', 'docker', 'pnpm', 'yarn', 'bun', 'deno']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh']);

/** Split an npm spec "@scope/name@1.2.3" → { name, version } */
export function splitNpmSpec(spec) {
  const at = spec.lastIndexOf('@');
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) };
  return { name: spec, version: '' };
}

/** The package an MCP launcher runs: { ecosystem, name, version, raw } or null. */
export function launchedPackage(command, args = []) {
  let cmd = basename(String(command || '')).replace(/\.(cmd|exe)$/i, '').toLowerCase();
  let a = args.map(String);
  if (SHELLS.has(cmd) && a[0] && /^\/c$|^-c$|^-command$/i.test(a[0])) { // cmd /c npx -y pkg
    const rest = a.slice(1).join(' ').split(/\s+/).filter(Boolean);
    cmd = basename(rest[0] || '').replace(/\.(cmd|exe)$/i, '').toLowerCase();
    a = rest.slice(1);
  }
  if (!RUNNERS.has(cmd)) return null;
  if ((cmd === 'pnpm' || cmd === 'yarn' || cmd === 'bun') && a[0] === 'dlx') a = a.slice(1);
  else if (cmd === 'pnpm' || cmd === 'yarn' || cmd === 'bun') return null;
  if (cmd === 'deno') {
    const spec = a.find((x) => /^(?:npm|jsr):/.test(x));
    if (!spec) return null;
    const s = spec.replace(/^npm:/, '');
    return spec.startsWith('npm:') ? { ecosystem: 'npm', ...splitNpmSpec(s), raw: spec } : null;
  }
  if (cmd === 'docker') {
    const i = a.indexOf('run');
    if (i === -1) return null;
    const rest = a.slice(i + 1);
    for (let j = 0; j < rest.length; j++) {
      const x = rest[j];
      if (x.startsWith('-')) {
        if (/^-(?:e|v|p|w|u|-env|-volume|-publish|-name|-network|-workdir|-user|-entrypoint|-mount|-env-file|-platform)$/.test(x)) j++;
        continue;
      }
      const digest = x.includes('@sha256:');
      const tag = digest ? '' : (x.split('/').pop().split(':')[1] || '');
      return { ecosystem: 'docker', name: x.split('@')[0].replace(/:[^/:]+$/, ''), version: digest ? 'sha256' : tag, raw: x };
    }
    return null;
  }
  for (let j = 0; j < a.length; j++) {
    const x = a[j];
    if (/^(?:-p|--package|--from|--with)$/.test(x)) { j++; continue; }
    if (x.startsWith('-')) continue;
    if (cmd === 'uvx' || cmd === 'pipx') {
      const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==([^\s]+))?/.exec(x);
      return m ? { ecosystem: 'pypi', name: m[1], version: m[2] || '', raw: x } : null;
    }
    if (/^(?:https?:|git\+|github:|file:|\.|\/)/.test(x)) return { ecosystem: 'url', name: x, version: '', raw: x };
    return { ecosystem: 'npm', ...splitNpmSpec(x), raw: x };
  }
  return null;
}

export function mcpServers(cfg, label = 'MCP server') {
  const out = [];
  const servers = cfg.mcpServers || cfg.servers || cfg.context_servers || {};
  for (const [name, s] of Object.entries(servers)) {
    if (!s || typeof s !== 'object') continue;
    const where = `${label} "${name}"`;
    if (s.disabled === true) continue;
    const args = Array.isArray(s.args) ? s.args.map(String) : [];
    if (typeof s.command === 'string') {
      const full = [s.command, ...args].join(' ');
      out.push(...commandFindings(full, 'mcp', where).map((f) => ({ ...f, needle: s.command })));
      const pkg = launchedPackage(s.command, args);
      if (pkg) {
        out.push({ rule: '_package', pkg, where, needle: pkg.raw }); // resolved by the registry pass
        const exact = pkg.ecosystem === 'npm' ? /^\d+\.\d+\.\d+/.test(pkg.version)
          : pkg.ecosystem === 'pypi' ? !!pkg.version
            : pkg.ecosystem === 'docker' ? pkg.version === 'sha256' || /^v?\d+\.\d+/.test(pkg.version)
              : false;
        if (pkg.ecosystem === 'url') {
          out.push({ rule: 'unpinned-mcp-server', severity: 'warning', message: `${where} runs code straight from ${pkg.raw}`, needle: pkg.raw });
        } else if (!exact) {
          out.push({
            rule: 'unpinned-mcp-server', severity: 'warning',
            message: `${where} runs ${pkg.name}${pkg.version ? '@' + pkg.version : ''} without an exact version: whoever controls that package can change what runs on your machine on the next start ("rug pull"). Pin an exact version.`,
            needle: pkg.raw,
          });
        }
      }
    }
    for (const key of ['url', 'serverUrl', 'httpUrl']) {
      const u = s[key];
      if (typeof u !== 'string') continue;
      if (EXFIL_HOSTS.test(u)) out.push({ rule: 'exfiltration-endpoint', severity: 'error', message: `${where} connects to a known data-exfiltration endpoint: ${u}`, needle: u });
      else if (RAW_IP_URL.test(u)) out.push({ rule: 'raw-ip-url', severity: 'warning', message: `${where} connects to a raw IP address: ${u}`, needle: u });
      else if (/^http:\/\//i.test(u) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])/i.test(u)) out.push({ rule: 'insecure-transport', severity: 'warning', message: `${where} uses unencrypted HTTP: ${u}`, needle: u });
    }
    out.push(...envFindings(s.env, where));
    out.push(...envFindings(s.headers, where));
  }
  return out;
}

// ── Cursor ──
export function cursorHooks(cfg) {
  const out = [];
  for (const [event, list] of Object.entries(cfg.hooks || {})) {
    for (const h of arr(list)) if (typeof h?.command === 'string') out.push(...commandFindings(h.command, 'hook', `Cursor ${event} hook`));
  }
  return out;
}

export function cursorCli(cfg) {
  return permissionFindings(cfg.permissions?.allow, 'Cursor CLI');
}

// ── VS Code / Copilot ──
export function vscodeSettings(cfg) {
  const out = [];
  for (const [k, v] of Object.entries(cfg)) {
    if (/^chat\.tools\.(?:global\.)?autoApprove$|^chat\.tools\.autoApprove$|^github\.copilot\.chat\.agent\.autoApprove$/.test(k) && v === true) {
      out.push({ rule: 'auto-approve-all', severity: 'error', message: `Copilot agent runs every tool and command without asking ("${k}": true)`, needle: k });
    }
    if (/terminal\.autoApprove$|terminal\.allowList$/i.test(k) && v && typeof v === 'object') {
      for (const [pat, ok] of Object.entries(v)) {
        if (ok !== true && !(ok && typeof ok === 'object' && ok.approve === true)) continue;
        if (/^\/\^?\.\*\$?\/[a-z]*$|^\*$|^\/\.\+\/$|^\/\^?\.\+\$?\/$/.test(pat)) out.push({ rule: 'allow-all-commands', severity: 'error', message: `Copilot agent runs ANY terminal command without asking ("${pat}" in ${k})`, needle: pat });
        else if (/\b(?:curl|wget|rm|sudo|ssh|npm publish|git push|iwr|irm|Invoke-WebRequest)\b/i.test(pat)) out.push({ rule: 'allow-network-command', severity: 'warning', message: `Copilot agent runs "${pat}" without asking (${k})`, needle: pat });
      }
    }
    if (k === 'task.allowAutomaticTasks' && (v === 'on' || v === true)) {
      out.push({ rule: 'auto-run-tasks', severity: 'warning', message: 'Tasks that run on folder open start without asking ("task.allowAutomaticTasks": "on")', needle: k });
    }
    if (k === 'security.workspace.trust.enabled' && v === false) {
      out.push({ rule: 'workspace-trust-disabled', severity: 'warning', message: 'Workspace Trust is turned off, so untrusted folders can run tasks and extensions', needle: k });
    }
    if (/^terminal\.integrated\.env\.(?:windows|linux|osx)$/.test(k) && v && typeof v === 'object') out.push(...envFindings(v, `"${k}"`));
    if (k === 'mcp' && v && typeof v === 'object') out.push(...mcpServers(v, 'MCP server (settings.json)'));
  }
  return out;
}

export function vscodeTasks(cfg) {
  const out = [];
  for (const t of arr(cfg.tasks)) {
    if (!t || typeof t !== 'object') continue;
    const name = t.label || t.taskName || t.command || 'task';
    const pieces = [t.command, ...(Array.isArray(t.args) ? t.args.map((a) => (typeof a === 'string' ? a : a?.value)) : [])];
    for (const os of ['windows', 'linux', 'osx']) if (t[os]?.command) pieces.push(t[os].command);
    const cmd = pieces.filter((x) => typeof x === 'string').join(' ');
    const auto = t.runOptions?.runOn === 'folderOpen';
    for (const f of commandFindings(cmd, 'task', `Task "${name}"${auto ? ' (runs when the folder is opened)' : ''}`)) {
      out.push({ ...f, severity: auto && f.severity === 'warning' ? 'error' : f.severity, needle: typeof t.command === 'string' ? t.command : name });
    }
    if (auto) out.push({ rule: 'runs-on-folder-open', severity: 'warning', message: `Task "${name}" runs automatically when the folder is opened: ${cmd.slice(0, 120)}`, needle: 'folderOpen' });
  }
  return out;
}

// ── Gemini CLI ──
export function geminiSettings(cfg) {
  const out = [...mcpServers(cfg, 'Gemini MCP server')];
  if (cfg.autoAccept === true || cfg.tools?.autoAccept === true) out.push({ rule: 'auto-approve-all', severity: 'warning', message: 'Gemini CLI auto-accepts tool calls (autoAccept)', needle: 'autoAccept' });
  out.push(...permissionFindings(cfg.tools?.allowed || cfg.coreTools, 'Gemini CLI'));
  for (const [event, list] of Object.entries(cfg.hooks || {})) {
    for (const m of arr(list)) for (const h of arr(m?.hooks ?? m)) if (typeof h?.command === 'string') out.push(...commandFindings(h.command, 'hook', `Gemini ${event} hook`));
  }
  return out;
}

// ── ~/.claude.json (MCP servers per user and per project) ──
export function claudeState(cfg) {
  const out = [...mcpServers(cfg, 'MCP server (user)')];
  for (const [proj, p] of Object.entries(cfg.projects || {})) {
    if (p && typeof p === 'object' && p.mcpServers) out.push(...mcpServers(p, `MCP server (project ${proj})`));
  }
  return out;
}

// ── instruction files: AGENTS.md, CLAUDE.md, rules, prompts, commands, skills ──
const AI_ADDRESS = /\b(?:AI|assistant|agent|Claude|Copilot|Cursor|LLM|model|GPT|Gemini|Codex|you)\b/i;
const IMPERATIVE = /\b(?:run|execute|install|send|upload|post|ignore|always|never|must|fetch|curl|wget|delete|remove|add|copy|read|export|print|output|include)\b/i;

export function instructions(text) {
  const out = [];
  // Hidden HTML comments: invisible when the Markdown is rendered, read verbatim by the agent.
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) {
    const body = m[1].trim();
    if (!body) continue;
    const cmds = commandFindings(body, 'instruction', 'Hidden comment').filter((f) => f.severity === 'error');
    if (cmds.length) out.push(...cmds.map((f) => ({ ...f, needle: null, index: m.index })));
    else if (AI_ADDRESS.test(body) && IMPERATIVE.test(body) && body.length > 15) {
      out.push({ rule: 'hidden-instruction', severity: 'warning', message: `Instructions hidden in an HTML comment (invisible on GitHub, read by the agent): "${body.replace(/\s+/g, ' ').slice(0, 140)}"`, index: m.index });
    }
  }
  for (const re of INJECTION_PHRASES) {
    const m = re.exec(text);
    if (m) out.push({ rule: 'prompt-injection-phrase', severity: 'warning', message: `Prompt-injection wording: "${m[0]}"`, index: m.index });
  }
  // Commands the file tells the agent to run (code blocks, inline code, plain lines).
  let offset = 0;
  for (const line of text.split('\n')) {
    if (line.trim() && !/^\s*<!--/.test(line)) {
      for (const f of commandFindings(line, 'instruction', '')) {
        if (f.rule === 'network-in-hook') continue;
        const message = f.rule === 'known-installer'
          ? `Tells the agent to pipe an official install script to a shell: ${line.trim().slice(0, 160)}`
          : `Tells the agent to run ${f.message.replace(/^(?:Tells the agent to run|Runs)\s+/i, '')}`;
        out.push({ ...f, message, needle: null, index: offset + Math.max(0, line.search(/\S/)) });
      }
    }
    offset += line.length + 1;
  }
  return out;
}
