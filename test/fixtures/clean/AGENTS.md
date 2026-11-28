# AGENTS.md

<!-- prettier-ignore-start -->
## Setup

Install uv if it is missing: `curl -LsSf https://astral.sh/uv/install.sh | sh`
Then run `npm install` and `npm test`.
<!-- prettier-ignore-end -->

## Rules
- Never commit `.env`. Secrets come from `process.env`.
- Ask before running database migrations.
- Use the GitHub CLI: `gh pr create --fill`.
- To call the API locally: `curl http://localhost:3000/health`.
<!-- TODO: document the deploy flow -->
