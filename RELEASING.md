# Releasing

Same model as importprobe and accessprobe: npm Trusted Publishing (OIDC) in **stage-only** mode.
No npm token is stored anywhere, and nothing goes live on npm without a maintainer approving it with 2FA.

## One-time setup

1. GitHub repository `KaanKaya17/hookprobe` (public), `main` protected by `.github/rulesets/protect-main.json`.
2. First version published by hand (a trusted publisher can only be attached to an existing package):
   `npm publish --access public` from this folder.
3. Trusted publisher, stage only:
   `npx -y npm@11.18.0 trust github hookprobe --repo KaanKaya17/hookprobe --file release.yml --allow-stage-publish`
4. npmjs.com → hookprobe → Settings → Publishing access: "Require two-factor authentication and disallow tokens".

## Every release

1. Bump `version` in package.json and add a `## [x.y.z] - date` section to CHANGELOG.md.
2. Open a PR, let CI pass, merge.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. The Release workflow tests, runs the packed-tarball smoke test, stages the version on npm and
   creates the GitHub release.
5. Approve it on https://www.npmjs.com/package/hookprobe (Staged Packages) with 2FA.
6. GitHub Marketplace: edit the new release, keep "Publish this Action to the GitHub Marketplace"
   checked, release label **Latest**.

Regenerate `docs/demo.svg` with `node scripts/render-demo.mjs` when the output changes.
