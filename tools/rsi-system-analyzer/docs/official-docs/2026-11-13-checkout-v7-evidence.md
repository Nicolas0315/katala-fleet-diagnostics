# Checkout v7 compatibility evidence

- Retrieved: 2026-11-13
- Scope: `.github/workflows/ci.yml`, PR #3.
- Official sources:
  - https://github.com/actions/checkout/blob/v7.0.1/README.md
  - https://github.com/actions/checkout/blob/v7.0.1/action.yml
  - https://api.github.com/repos/actions/checkout/git/ref/tags/v7.0.1
- The upstream tag resolves to commit
  `3d3c42e5aac5ba805825da76410c181273ba90b1`, matching the workflow pin.
- The action uses Node 24, as v5 already did. The documented minimum runner
  version is 2.327.1; this repository uses GitHub-hosted latest runners.
- The v7 restriction concerns fork checkouts under `pull_request_target` or
  `workflow_run`. This CI uses `pull_request` and pushes to `main`, so it does
  not need the unsafe-checkout override.
- CI retains `contents: read` and `persist-credentials: false`. No downstream
  step requires authenticated Git or credentials inside a Docker action.
- Validate the synchronized PR with the existing Windows, macOS, and Ubuntu
  CI matrix before merging. Older runs do not validate the current base.
- Rollback: restore the previous checkout pin in a reviewed change.
