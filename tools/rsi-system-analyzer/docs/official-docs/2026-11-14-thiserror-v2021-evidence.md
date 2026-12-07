# thiserror 2.0.21 dependency evidence

Reviewed on 2026-11-14 for PR #14.

- [Upstream release](https://github.com/dtolnay/thiserror/releases/tag/2.0.21)
  fixes parsing of generic unit variants in display expressions.
- [Tagged package manifest](https://github.com/dtolnay/thiserror/blob/2.0.21/Cargo.toml)
  declares Rust 1.77 and an exact dependency on `thiserror-impl =2.0.21`.
  This workspace requires Rust 1.96, so the updated compiler requirement is
  below the workspace minimum.

The lockfile updates both packages together, retaining their registry source
and dependency edges. The workspace's `thiserror = "2.0.19"` requirement permits
the patch update. Existing consumers derive errors for probe failures, safe SSH
aliases, fleet framing, knowledge retrieval, and AI packet eligibility. Their
display expressions use static strings or named numeric fields; they do not use
the generic unit variant syntax addressed by this release.

No collector, error definition, serialized schema, or runtime side-effect path
changes in this update. Validation uses the existing locked cross-platform CI
after synchronizing current main; historical CI results do not establish that
the new dependency combination passes. Local build and installation were not
performed due to the review's disk-use constraint. Reverting both lockfile
entries together restores the previous dependency version.
