# Public-release history runbook

This runbook is intentionally non-executable until an operator selects a
publication option. It prevents publication of legacy repository history that
contains non-public device identity.

## Preconditions

1. Current branch passes tests, lint, source-boundary checks, secret scanning,
   and independent review.
2. The existing repository stays private until the selected option's final
   verification succeeds.
3. The operator records the exact repository target and confirms that no
   existing public pull request, Actions run, release asset, issue attachment,
   or fork is being treated as a safe public artifact.

## Option A: new clean public repository

Create a distinct public repository from a newly initialized root commit of the
reviewed tree. Keep the existing repository private as the historical archive.
This is the recommended path because it does not expose existing pull-request
or Actions records.

Before publication, choose the new public repository name explicitly. Do not
rename the archive and reuse its old name: GitHub documents that repository
renames retain redirects.

## Option B: destructive replacement of the existing repository

Use only after explicit operator approval. This option requires a verified
external bundle backup before any branch, repository, or visibility mutation.

### Backup, retention, and restore

Use an operator-selected backup root outside the repository. The backup root
must contain only history bundles for this repository.

```powershell
$backupRoot = 'D:\operator-backups\rsi-system-analyzer-history'
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$bundleDir = Join-Path $backupRoot $timestamp
New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null
git bundle create (Join-Path $bundleDir 'pre-public-history.bundle') --all
git bundle verify (Join-Path $bundleDir 'pre-public-history.bundle')

# Retention: keep at most three newest bundles and delete bundles older than 30 days.
$bundles = Get-ChildItem -LiteralPath $backupRoot -Directory |
  Sort-Object LastWriteTime -Descending
$bundles | Select-Object -Skip 3 | Remove-Item -Recurse -Force
$bundles | Where-Object LastWriteTime -lt (Get-Date).AddDays(-30) |
  Remove-Item -Recurse -Force
```

Restore into a new local directory, never over an active worktree:

```powershell
git clone (Join-Path $bundleDir 'pre-public-history.bundle') restored-history
```

Record the generated bundle path, SHA-256, verification output, and the exact
remote refs before replacing anything. Do not proceed if bundle verification
fails.

## Required post-publication checks

1. Clone the public repository into a new directory.
2. Inspect all public refs and PRs.
3. Run Gitleaks and the device-identity corpus against the public clone.
4. Inspect Actions history and logs from an unauthenticated browser session.
5. Run the public CI workflow and verify all three operating-system jobs start
   and execute steps.

Any failed check returns the repository to private visibility before further
changes.
