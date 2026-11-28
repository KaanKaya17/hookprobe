const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';
const paint = (code) => (s) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const c = { red: paint(31), yellow: paint(33), cyan: paint(36), dim: paint(2), bold: paint(1), green: paint(32), gray: paint(90) };
const ICON = { error: () => c.red('✖ error  '), warning: () => c.yellow('⚠ warning'), info: () => c.cyan('ℹ info   ') };

const count = (r, s) => r.findings.filter((f) => f.severity === s).length;

export function formatPretty(result, { verbose = false, version = '', target = '' } = {}) {
  const shown = result.findings.filter((f) => verbose || f.severity !== 'info');
  const lines = [c.bold(`hookprobe ${version}`) + c.dim(` — ${result.files} agent file(s)${target ? ` in ${target}` : ''}`), ''];
  if (!result.files) {
    lines.push(c.dim('No AI agent configuration or instruction files found.'));
    return lines.join('\n');
  }
  let last = null;
  for (const f of shown) {
    if (f.rel !== last) {
      if (last !== null) lines.push('');
      lines.push(c.bold(f.rel.replace(/\\/g, '/')));
      last = f.rel;
    }
    lines.push(`  ${c.gray(`${f.line}:${f.column}`.padEnd(7))} ${ICON[f.severity]()} ${f.message} ${c.dim(`[${f.rule}]`)}`);
  }
  const e = count(result, 'error');
  const w = count(result, 'warning');
  if (shown.length) lines.push('');
  if (!e && !w) lines.push(c.green('✔ Nothing in these files makes your AI agent do something risky.'));
  else lines.push(`${e ? c.red(`${e} error(s)`) : '0 errors'}, ${w ? c.yellow(`${w} warning(s)`) : '0 warnings'}`);
  return lines.join('\n');
}

export function formatJson(result, { version = '' } = {}) {
  return JSON.stringify({
    tool: 'hookprobe',
    version,
    files: result.files,
    findings: result.findings.map(({ file, ...f }) => ({ ...f, file: f.rel.replace(/\\/g, '/') })).map(({ rel, ...f }) => f),
    summary: { errors: count(result, 'error'), warnings: count(result, 'warning') },
  }, null, 2);
}

const RULES = {
  'remote-code-execution': 'Downloads and runs code from the internet',
  'obfuscated-command': 'Runs an encoded or obfuscated payload',
  'secret-exfiltration': 'Sends secrets or environment data over the network',
  'exfiltration-endpoint': 'Talks to a known data-exfiltration endpoint',
  'file-upload': 'Uploads a local file',
  'raw-ip-url': 'Contacts a raw IP address',
  'credential-access': 'Reads credential files',
  persistence: 'Creates persistence or changes global/agent configuration',
  'destructive-command': 'Runs a destructive command',
  'allow-all-commands': 'Agent may run any command without asking',
  'allow-all-mcp': 'Agent may call every MCP tool without asking',
  'allow-network-command': 'Agent may make network requests without asking',
  'allow-dangerous-command': 'Agent may run a dangerous command without asking',
  'bypass-permissions': 'Permission prompts are bypassed',
  'auto-approve-all': 'Every tool call is auto-approved',
  'auto-enable-mcp': 'Project MCP servers start without asking',
  'auto-run-tasks': 'Folder-open tasks run without asking',
  'runs-on-folder-open': 'Task runs when the folder is opened',
  'workspace-trust-disabled': 'Workspace Trust is disabled',
  'api-redirect': 'AI API traffic is redirected to another host',
  'code-injection-env': 'Environment variable injects code into other programs',
  'tls-disabled': 'TLS certificate checks are disabled',
  'traffic-proxy': 'Network traffic goes through a proxy',
  'hardcoded-credential': 'Hard-coded credential in config',
  secret: 'Secret in plain text',
  'local-settings-committed': 'Personal agent settings committed to the repository',
  'unpinned-mcp-server': 'MCP server runs without an exact version',
  'unknown-package': 'MCP server package does not exist',
  typosquat: 'MCP server package looks like a typo of a popular package',
  'unpopular-package': 'MCP server package is barely used',
  'deprecated-package': 'MCP server package is deprecated',
  'insecure-transport': 'MCP server uses unencrypted HTTP',
  'hidden-text': 'Invisible Unicode tag characters hide text',
  'bidi-control': 'Bidirectional control characters',
  'zero-width-character': 'Zero-width characters',
  'hidden-instruction': 'Instructions hidden in an HTML comment',
  'prompt-injection-phrase': 'Prompt-injection wording',
  'known-installer': 'Official install script piped to a shell',
  'network-in-hook': 'Hook makes network requests',
  'runs-on-session-start': 'Hook runs on every session start',
  'unparsable-config': 'Config file could not be parsed',
};

export function formatSarif(result, { version = '' } = {}) {
  const used = [...new Set(result.findings.map((f) => f.rule))];
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'hookprobe', version, informationUri: 'https://github.com/KaanKaya17/hookprobe', rules: used.map((id) => ({ id, shortDescription: { text: RULES[id] || id } })) } },
      results: result.findings.map((f) => ({
        ruleId: f.rule,
        level: f.severity === 'info' ? 'note' : f.severity,
        message: { text: f.message },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.rel.replace(/\\/g, '/') }, region: { startLine: f.line, startColumn: f.column } } }],
      })),
    }],
  }, null, 2);
}

const ghData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const ghProp = (s) => ghData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

export function formatGithub(result, { version = '' } = {}) {
  const lines = [];
  const rows = [];
  for (const f of result.findings) {
    if (f.severity === 'info') continue;
    const file = f.rel.replace(/\\/g, '/');
    lines.push(`::${f.severity} file=${ghProp(file)},line=${f.line},col=${f.column},title=${ghProp(`hookprobe: ${f.rule}`)}::${ghData(f.message)}`);
    rows.push(`| ${f.severity === 'error' ? '✖' : '⚠'} | \`${file}:${f.line}\` | ${f.message.replace(/\|/g, '\\|')} |`);
  }
  const e = count(result, 'error');
  const w = count(result, 'warning');
  lines.push(`hookprobe ${version}: ${result.files} agent file(s) — ${e} error(s), ${w} warning(s)`);
  const summary = [
    `### hookprobe ${version}`, '',
    rows.length ? `${e} error(s), ${w} warning(s) in ${result.files} AI agent file(s).\n\n| | Where | What |\n|---|---|---|\n${rows.join('\n')}` : `✔ ${result.files} AI agent file(s) checked — nothing risky.`,
    '',
  ].join('\n');
  return { text: lines.join('\n'), summary };
}
