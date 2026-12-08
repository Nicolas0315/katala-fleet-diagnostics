# clap 4.6.7 dependency evidence

Reviewed on 2026-11-14 for PR #13.

The published crate manifests are the dependency contract:

- [clap 4.6.7](https://docs.rs/crate/clap/4.6.7/source/Cargo.toml)
  requires exactly clap_builder 4.6.7 and optional clap_derive 4.6.7.
- [clap_builder 4.6.7](https://docs.rs/crate/clap_builder/4.6.7/source/Cargo.toml)
  retains the enabled anstream, anstyle, clap_lex, and strsim dependencies.
- [clap_derive 4.6.7](https://docs.rs/crate/clap_derive/4.6.7/source/Cargo.toml)
  requires syn 3.0.2 or compatible; the lockfile selects syn 3.0.3.

These manifests were inspected in the existing Cargo registry cache. Each
cached crate archive's SHA-256 matches its Cargo.lock checksum. All three
declare Rust 1.85 as their minimum, below the workspace's Rust 1.96.

The final lockfile changes only these three packages. The original PR also
selected older windows-sys versions for six unrelated dependencies; retain
main's existing selections to keep this update scoped to clap. No collector,
schema, command implementation, or CLI argument declaration changes.

The existing CLI integration suite covers help, enum options, positional
snapshot paths, subcommands, and hidden transport markers. The final head is
validated by the existing locked CI on Linux, macOS, and Windows; the PR review
records actual results separately. No local build is required for this evidence.
Rollback is the reverse of the three clap package changes in Cargo.lock.
