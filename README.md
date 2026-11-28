# hookprobe

[![npm](https://img.shields.io/npm/v/hookprobe)](https://www.npmjs.com/package/hookprobe)
[![CI](https://github.com/KaanKaya17/hookprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/KaanKaya17/hookprobe/actions/workflows/ci.yml)
[![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](package.json)
[![license](https://img.shields.io/npm/l/hookprobe)](LICENSE)

**See what a repository makes your AI coding agent do — before you open it.**

Clone a repo, open it in Claude Code, Cursor or VS Code, and its config files decide
what happens next: a `SessionStart` hook can run a downloaded script, a settings file can
send your API traffic (and key) to someone else's server, a task can run the moment the
folder opens, and an `AGENTS.md` can hide instructions in characters you can't see.
Attackers already do this — worms poison agent config files, and prompt injections
make agents edit their own settings.

hookprobe reads those files and tells you, line by line, what is risky.

![hookprobe on a repository with poisoned agent configuration](docs/demo.svg)

```bash
npx hookprobe                     # this repository
npx hookprobe path/to/cloned-repo # a repository you are about to open
npx hookprobe --user              # your own agent config (~/.claude, Cursor, VS Code, Claude Desktop…)
npx hookprobe init                # stop Claude Code from writing risky things into its own config
```

**Zero dependencies.** A security tool should not add to your supply chain.

## What it finds

| Where | What | Rule |
|---|---|---|
| Hooks, tasks, helpers, MCP launchers | code downloaded and piped to a shell (`curl … \| sh`, `iwr … \| iex`, `node -e "fetch().then(eval)"`) | `remote-code-execution` |
| | encoded payloads (`base64 -d \| sh`, `powershell -enc`) | `obfuscated-command` |
| | environment / tokens / `.env` / SSH keys sent over the network; known exfiltration endpoints (webhook.site, Discord/Telegram webhooks, ngrok, pastebin…) | `secret-exfiltration`, `exfiltration-endpoint` |
| | reading credential files, persistence (shell rc, cron, autorun, global git/npm config, **other agent configs**), destructive commands | `credential-access`, `persistence`, `destructive-command` |
| Claude Code `settings.json` | `Bash(*)`, `bypassPermissions`, `enableAllProjectMcpServers`, `apiKeyHelper` / `statusLine` commands | `allow-all-commands`, `bypass-permissions`, `auto-enable-mcp` |
| | `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` pointing at a non-official host — your prompts, code and API key go there | `api-redirect` |
| | `NODE_OPTIONS=--require …`, `LD_PRELOAD`, TLS checks off, proxies | `code-injection-env`, `tls-disabled`, `traffic-proxy` |
| | `settings.local.json` committed to the repo | `local-settings-committed` |
| VS Code / Copilot | tasks with `runOn: folderOpen`, `task.allowAutomaticTasks`, `chat.tools.autoApprove`, catch-all terminal auto-approve, Workspace Trust off | `runs-on-folder-open`, `auto-approve-all`, … |
| MCP servers (`.mcp.json`, Cursor, VS Code, Gemini, Claude Desktop, Windsurf) | no exact version (rug pull), package doesn't exist on npm, typo of a popular package, barely used, deprecated, raw-IP or plain-HTTP URLs | `unpinned-mcp-server`, `unknown-package`, `typosquat`, … |
| `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, Cursor/Windsurf/Cline rules, Copilot instructions & prompts, Claude commands/agents/skills | invisible Unicode **tag characters** (decoded and shown), bidi controls, zero-width characters | `hidden-text`, `bidi-control`, `zero-width-character` |
| | instructions hidden in HTML comments, "ignore previous instructions", "don't tell the user", commands the file tells the agent to run | `hidden-instruction`, `prompt-injection-phrase`, … |
| Every file | API keys and tokens in plain text (shown masked) | `secret`, `hardcoded-credential` |

Official install scripts (uv, bun, rustup, Homebrew, nvm, …) in setup docs are noted, not flagged.
Dot-folders are matched in any case — `.VSCode/tasks.json` runs like `.vscode/tasks.json` on Windows and macOS.

Checked on 92 real agent config files from public GitHub repositories: no false errors; it did find
MCP configs pointing at npm packages that don't exist (e.g. `@context7/mcp-server` instead of
`@upstash/context7-mcp`) — exactly the names an attacker would register.

## Stop the agent from poisoning its own config

A prompt injection (in a web page, an issue, a file, a tool result) can tell the agent to
add a hook or widen its permissions. `hookprobe init` adds a Claude Code `PreToolUse`
guard: before the agent writes or edits **its own** configuration or instruction files,
hookprobe checks the new content and blocks anything risky, telling the agent why.

```bash
npx hookprobe init      # merges into .claude/settings.json, keeps your settings
```

<details><summary>Manual setup</summary>

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Write|Edit|MultiEdit",
        "hooks": [{ "type": "command", "command": "npx -y hookprobe guard" }] }
    ]
  }
}
```
Only changes that *add* a risk are blocked; files that aren't agent config are ignored.
</details>

## GitHub Action

Annotates pull requests on the exact lines and writes a job summary:

```yaml
- uses: actions/checkout@v5
  with: { fetch-depth: 0 }      # only needed for changed-only
- uses: KaanKaya17/hookprobe@v0.1.1   # or pin the commit SHA
  with:
    changed-only: true          # on PRs: only agent files the PR touches
    fail-on: error              # error | warning | never
    sarif: hookprobe.sarif      # optional, for github/codeql-action/upload-sarif
```

Outputs: `errors`, `warnings`. The action has no dependencies and runs the code of the ref you pin.

## Options

```
--user           scan your own agent config instead of a repository
--base <ref>     only agent files changed since <ref>
--json | --sarif | --github     output formats (--sarif-file F writes SARIF too)
--offline        skip npm checks of MCP server packages
--strict         exit 1 on warnings too
--verbose        also show info notes
```

Exit code `1` when errors are found (`--strict`: warnings too), `0` when clean.
Add paths to `.hookprobeignore` (one glob per line) to skip them.

## Privacy

Everything runs locally. The only network calls are npm registry lookups of **MCP server
package names** (existence, weekly downloads, deprecation); `--offline` turns them off.
Secrets are never printed — only their kind and a masked prefix.

## Part of the probe family

- [importprobe](https://github.com/KaanKaya17/importprobe) — catches imports and APIs your AI agent made up.
- [accessprobe](https://github.com/KaanKaya17/accessprobe) — proves your Supabase/Firebase access rules hold.

## License

MIT
