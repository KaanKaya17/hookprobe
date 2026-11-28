# Changelog

## [0.1.1] - 2026-11-28

- GitHub Action is listed on the Marketplace as **hookprobe scan** (the name "hookprobe" belongs to an
  existing GitHub organization, which Marketplace does not allow). Usage is unchanged:
  `uses: KaanKaya17/hookprobe@v0.1.1`. No code changes.

## [0.1.0] - 2026-11-28

First release.

- Scans Claude Code, Cursor, VS Code/Copilot, Gemini CLI, Windsurf, Cline, Roo, Kiro and Junie
  configuration and instruction files in a repository (`hookprobe [folder]`) or on your machine
  (`hookprobe --user`).
- Finds hooks/tasks/helpers that run downloaded or obfuscated code, exfiltrate secrets, read
  credentials or create persistence; allow-all permissions and auto-approval; AI API traffic
  redirected via `*_BASE_URL`; code injected via `NODE_OPTIONS`; tasks that run on folder open;
  unpinned, non-existent, typo-squatted, barely used or deprecated MCP server packages; hidden
  Unicode (tag characters decoded), bidi and zero-width characters; hidden HTML-comment
  instructions and prompt-injection wording; secrets in plain text (masked).
- `hookprobe guard` / `hookprobe init`: a Claude Code PreToolUse hook that blocks the agent from
  writing risky changes into its own configuration.
- Output as text, `--json`, `--sarif`, `--github`; `--base <ref>` for pull requests.
- GitHub Action with PR annotations, job summary, SARIF and outputs.
- Zero dependencies.
