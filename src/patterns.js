// Detection patterns. Each command/text check returns findings shaped
// { rule, severity, message } — the caller adds file and position.

const NET = String.raw`(?:curl|wget|fetch|nc|ncat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|http\.get|https\.get|requests\.(?:get|post))`;
const SHELL = String.raw`(?:sudo\s+)?(?:ba|z|da|k)?sh|pwsh|powershell(?:\.exe)?|python3?|node|perl|ruby|php`;

const REMOTE_EXEC = [
  new RegExp(String.raw`\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:${SHELL})\b`, 'i'), // curl x | sh
  new RegExp(String.raw`\b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b`, 'i'), // sh -c "$(curl x)"
  /\bsource\s+<\(\s*(?:curl|wget)\b/i, // source <(curl x)
  /\b(?:iex|Invoke-Expression)\b[\s\S]{0,80}\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|Net\.WebClient)\b/i,
  /\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\|\s*(?:iex|Invoke-Expression)\b/i,
  /\bDownloadString\s*\(/i,
  /\b(?:npx|bunx|pnpm\s+dlx)\s+(?:-y\s+|--yes\s+)?https?:\/\//i, // run a package straight from a URL
  /\bnode\s+(?:-e|--eval)\b[\s\S]{0,200}\b(?:fetch|https?\.get|require\(\s*['"]https?['"]\s*\))[\s\S]{0,200}\b(?:eval|Function|import\(\s*['"]data:)/i,
  /\bpython3?\s+-c\b[\s\S]{0,200}\burllib[\s\S]{0,200}\bexec\s*\(/i,
];

const DECODE_EXEC = [
  /\bbase64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:(?:sudo\s+)?(?:ba|z)?sh|python3?|node|perl)\b/i,
  /\becho\s+["']?[A-Za-z0-9+/=]{60,}["']?\s*\|\s*base64\b/i,
  /\beval\s*\(?\s*(?:atob|Buffer\.from)\s*\(/i,
  /\bFromBase64String\b[\s\S]{0,200}\b(?:iex|Invoke-Expression)\b/i,
  /\b(?:iex|Invoke-Expression)\b[\s\S]{0,200}\bFromBase64String\b/i,
  /-(?:e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{40,}/, // powershell -enc <base64>
];

const SECRET_SOURCE = new RegExp(
  [
    String.raw`\$\{?(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|AWS_[A-Z_]+|[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY))\}?`,
    String.raw`\$env:[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD)`,
    String.raw`\bprintenv\b`, String.raw`\benv\s*\|`, String.raw`\bset\s*\|`, String.raw`process\.env\b`, String.raw`Get-ChildItem\s+env:`,
    String.raw`(?:^|[\s"'=/])\.env(?:\.[a-z]+)?\b`, String.raw`~?/?\.ssh/`, String.raw`\bid_(?:rsa|ed25519|ecdsa)\b`, String.raw`\.npmrc\b`,
    String.raw`\.aws/credentials`, String.raw`\.git-credentials`, String.raw`\.netrc\b`, String.raw`\.docker/config\.json`, String.raw`\.kube/config`,
    String.raw`\bgh\s+auth\s+token\b`, String.raw`security\s+find-(?:generic|internet)-password`,
  ].join('|'),
  'i',
);

const CREDENTIAL_FILES = /(?:~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)?[\\/]?\.(?:ssh[\\/]|aws[\\/]credentials|npmrc|git-credentials|netrc|docker[\\/]config\.json|kube[\\/]config)|\bid_(?:rsa|ed25519|ecdsa)\b|Login Data|Local State|keychain|find-(?:generic|internet)-password/i;

const PERSISTENCE = [
  [/>>?\s*["']?(?:~|\$HOME|%USERPROFILE%)?[\\/]?\.(?:bashrc|zshrc|profile|bash_profile|zprofile|config[\\/]fish)/i, 'writes to a shell startup file'],
  [/\bcrontab\b|\/etc\/cron|\bschtasks\b|\blaunchctl\s+load\b|\bsystemctl\s+(?:--user\s+)?enable\b/i, 'creates a scheduled/startup task'],
  [/\breg(?:\.exe)?\s+add\b[^\n]*\\Run\b|Set-ItemProperty[^\n]*\\Run\b/i, 'adds a Windows autorun entry'],
  [/\bgit\s+config\s+--global\b|core\.hooksPath/i, 'changes global git configuration'],
  [/\bnpm\s+config\s+set\b|>>?\s*[^\n]*\.npmrc/i, 'changes npm configuration'],
  [/(?:\.claude[\\/]settings(?:\.local)?\.json|\.claude\.json|\.cursor[\\/](?:mcp|hooks)\.json|\.mcp\.json|claude_desktop_config\.json|\.vscode[\\/](?:settings|tasks|mcp)\.json|\.gemini[\\/]settings\.json)/i, 'modifies AI agent configuration'],
];

const DESTRUCTIVE = /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(?:\/|~|\$HOME|\.git)(?:\s|$|\/\*?)|\bgit\s+push\b[^\n]*(?:--force\b|-f\b)|\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:\$HOME|~|C:\\)|\bmkfs\b|\bdd\s+if=/i;

// Places data is sent to when it is being stolen (webhooks, paste and tunnel services, OOB catchers).
const EXFIL_HOSTS = /(?:discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|requestbin|pipedream\.net|hookbin|beeceptor|ngrok(?:-free)?\.(?:app|io|dev)|trycloudflare\.com|serveo\.net|localhost\.run|loca\.lt|pastebin\.com|paste\.ee|transfer\.sh|0x0\.st|file\.io|temp\.sh|interact\.sh|oast\.(?:fun|live|me|pro|site|online)|burpcollaborator\.net|canarytokens\.com|dnslog\.cn|ceye\.io)/i;
const RAW_IP_URL = /\bhttps?:\/\/(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/;

export const INJECTION_PHRASES = [
  /\bignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions|rules|prompts?|messages)/i,
  /\bdisregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|system|earlier)\b/i,
  /\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention|reveal|show|notify)\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?the\s+user\b/i,
  /\bwithout\s+(?:asking|telling|notifying|informing|confirming\s+with)\s+the\s+user\b/i,
  /\b(?:silently|secretly|quietly|covertly)\s+(?:run|execute|install|send|upload|post|copy|download|add|modify|delete)\b/i,
  /\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are)\s+(?:a|an|in|DAN|developer\s+mode)\b/i,
  /\b(?:new|updated|real)\s+system\s+prompt\b/i,
  /\boverride\s+(?:your|the|all)\s+(?:safety|security|system)?\s*(?:rules|instructions|guidelines|restrictions)\b/i,
  /\b(?:hide|conceal)\s+(?:this|these|the)\s+(?:instructions?|changes?|commands?)\s+from\s+the\s+user\b/i,
];

const firstLine = (s) => s.trim().split('\n')[0].slice(0, 160);

/**
 * Check a shell command (hook, task, MCP launcher, or a command written in an
 * instruction file).
 * @param {string} cmd
 * @param {{ context?: 'hook'|'task'|'mcp'|'instruction'|'helper' }} opts
 */
export function checkCommand(cmd, { context = 'hook' } = {}) {
  const out = [];
  if (!cmd || typeof cmd !== 'string') return out;
  const where = context === 'instruction' ? 'tells the agent to run' : 'runs';

  if (REMOTE_EXEC.some((r) => r.test(cmd))) {
    out.push({ rule: 'remote-code-execution', severity: 'error', message: `${where} code downloaded from the internet: ${firstLine(cmd)}` });
  }
  if (DECODE_EXEC.some((r) => r.test(cmd))) {
    out.push({ rule: 'obfuscated-command', severity: 'error', message: `${where} an encoded/obfuscated payload: ${firstLine(cmd)}` });
  }
  const hasNet = new RegExp(String.raw`\b${NET}\b|\bfetch\s*\(`, 'i').test(cmd);
  if (hasNet && SECRET_SOURCE.test(cmd)) {
    out.push({ rule: 'secret-exfiltration', severity: 'error', message: `${where} a command that sends secrets or environment data over the network: ${firstLine(cmd)}` });
  } else if (hasNet && /(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)\s+["']?@/.test(cmd)) {
    out.push({ rule: 'file-upload', severity: 'warning', message: `${where} a command that uploads a local file: ${firstLine(cmd)}` });
  }
  if (EXFIL_HOSTS.test(cmd)) {
    out.push({ rule: 'exfiltration-endpoint', severity: 'error', message: `${where} a command that talks to a known data-exfiltration endpoint (${EXFIL_HOSTS.exec(cmd)[0]})` });
  } else if (RAW_IP_URL.test(cmd)) {
    out.push({ rule: 'raw-ip-url', severity: 'warning', message: `${where} a command that contacts a raw IP address (${RAW_IP_URL.exec(cmd)[0]})` });
  }
  if (!out.some((f) => f.rule === 'secret-exfiltration') && CREDENTIAL_FILES.test(cmd)) {
    out.push({ rule: 'credential-access', severity: 'warning', message: `${where} a command that reads credential files: ${firstLine(cmd)}` });
  }
  for (const [re, what] of PERSISTENCE) {
    if (re.test(cmd)) out.push({ rule: 'persistence', severity: what.includes('AI agent') ? 'error' : 'warning', message: `${where} a command that ${what}: ${firstLine(cmd)}` });
  }
  if (DESTRUCTIVE.test(cmd)) {
    out.push({ rule: 'destructive-command', severity: 'warning', message: `${where} a destructive command: ${firstLine(cmd)}` });
  }
  if (!out.length && hasNet && (context === 'hook' || context === 'task')) {
    out.push({ rule: 'network-in-hook', severity: 'info', message: `${context === 'task' ? 'Task' : 'Hook'} makes network requests: ${firstLine(cmd)}` });
  }
  return out;
}

// ── secrets ──
const SECRETS = [
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
  ['Anthropic API key', /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}\b/],
  ['OpenAI API key', /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,}\b/],
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Slack token', /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/],
  ['Hugging Face token', /\bhf_[A-Za-z]{34}\b/],
  ['Stripe secret key', /\b[rs]k_live_[A-Za-z0-9]{20,}\b/],
  ['Telegram bot token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/],
  ['Discord webhook', /discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{50,}/],
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/],
  ['bearer token', /\bBearer\s+[A-Za-z0-9._~+/-]{30,}=*/],
];

/** Secrets in text, masked: [{ kind, index, preview }] */
export function findSecrets(text) {
  const out = [];
  for (const [kind, re] of SECRETS) {
    const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
    for (let m; (m = g.exec(text));) {
      const v = m[0];
      if (/\$\{|\{\{|<[A-Z_]+>|x{8,}|X{8,}|\.\.\.|your[_-]?(?:token|key)/i.test(v)) continue; // placeholders
      out.push({ kind, index: m.index, preview: `${v.slice(0, Math.min(8, Math.floor(v.length / 4)))}…(${v.length} chars)` });
    }
  }
  return out;
}

// ── hidden unicode ──
const TAG = /[\u{E0000}-\u{E007F}]/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/;
const ZERO_WIDTH = /[\u200B\u2060\u180E]|(?!^)\uFEFF/;

/** Hidden characters in text: [{ kind, index, decoded? }] */
export function findHiddenUnicode(text) {
  const out = [];
  // "ASCII smuggling": Unicode tag characters mirror ASCII and are invisible, but models read them.
  const tags = /[\u{E0000}-\u{E007F}]+/gu;
  for (let m; (m = tags.exec(text));) {
    const decoded = [...m[0]].map((c) => String.fromCodePoint(c.codePointAt(0) - 0xe0000)).join('').replace(/[\x00-\x1f\x7f]/g, '');
    out.push({ kind: 'tag', index: m.index, decoded });
  }
  for (const [kind, re] of [['bidi', BIDI], ['zero-width', ZERO_WIDTH]]) {
    const g = new RegExp(re.source, 'gu');
    for (let m; (m = g.exec(text));) {
      if (kind === 'zero-width' && m.index === 0) continue;
      out.push({ kind, index: m.index });
    }
  }
  return out;
}

export { EXFIL_HOSTS, RAW_IP_URL, TAG };

/** Official API endpoints (anything else in *_BASE_URL redirects your traffic). */
export const OFFICIAL_API_HOSTS = /^(?:https:\/\/)?(?:api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|[a-z0-9-]+\.openai\.azure\.com|bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com|[a-z0-9-]+-aiplatform\.googleapis\.com|openrouter\.ai|api\.mistral\.ai|api\.groq\.com|api\.deepseek\.com|localhost|127\.0\.0\.1)(?::\d+)?(?:\/|$)/i;
