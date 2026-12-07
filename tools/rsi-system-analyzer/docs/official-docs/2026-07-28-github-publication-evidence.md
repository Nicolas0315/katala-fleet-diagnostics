# GitHub public-release evidence

- Retrieved: 2026-07-28
- Repository state at retrieval: private repository, open pull request, existing
  Actions runs, and reachable history that includes non-public device identity.
- Official sources:
  - https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility
  - https://docs.github.com/en/repositories/creating-and-managing-repositories/renaming-a-repository
  - https://docs.github.com/en/repositories/creating-and-managing-repositories/deleting-a-repository
- Decision: do not change the existing repository visibility directly. GitHub
  documents that private-to-public visibility exposes code, Actions history, and
  Actions logs. A force-push cannot provide evidence that old pull-request or
  workflow references are absent from the public surface.
- Safe publication options:
  1. create a distinct, clean public repository from the reviewed root commit
     while retaining this repository as a private archive; or
  2. explicitly authorize destructive replacement/deletion of the existing
     repository after a verified bundle backup and retention procedure.
- Constraint: GitHub documents that a renamed repository's prior URL remains a
  redirect and recommends not reusing its old name for a new repository. A
  rename-and-recreate scheme is therefore not a clean public-release path.
- Verification after publication: inspect public visibility, default branch,
  all public refs, Actions history, public PRs, and the cloned public tree;
  rerun secret and device-identity gates against the public clone.
- Next refresh: immediately before any external publication.
