# Public history decision

Status: operator ratification required before destructive history replacement.

## Evidence

- The current working tree contains zero matches for the non-public device identity
  corpus.
- Every reachable commit descends from documentation that contained real
  private node labels, hardware assignments, and fleet-specific constraints.
- Gitleaks does not classify those strings as credentials, so a zero-secret
  result does not make the history suitable for public visibility.

## Independent review disagreement

- Codex Security public-surface review: history replacement required before
  publication.
- Claude Sonnet public-readiness review: no credential leak found and history
  replacement deemed unnecessary.

The reviews used different definitions: the Claude result addressed secret
material, while the Codex finding addresses personal machine identity. This
repository's public-release policy treats either class as a stop condition.

## Proposed resolution

Replace public remote history with one clean root commit containing the reviewed
current tree. Before replacement:

1. create a verified local Git bundle outside the repository;
2. retain the three newest bundles for at most 30 days;
3. prune older bundles in the same runbook;
4. record the exact restore command;
5. obtain a final different-engine review of the clean root tree;
6. force-push only the explicitly named repository refs;
7. verify all remote refs and public content after publication.

Required operator approval:

`I approve rewriting Git history for rsi-system-analyzer-v1 to remove non-public device identity references, with a backup/retention/restore plan first.`
