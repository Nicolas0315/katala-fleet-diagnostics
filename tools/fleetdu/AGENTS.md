# fleetdu Agent Rules

共通ルールは各AIのユーザー規則（`~/.claude/CLAUDE.md` / `~/.codex/AGENTS.md`）に従う。ここにはこのリポジトリ固有の事項だけを書く。

- 役割: フリートの容量を並列走査し、JSON と HDGraph 風の同心円 HTML にまとめる Rust 製 CLI（macOS / Windows）。
- 構成: `src/main.rs`（走査・集計・CLI）、`src/report.html`（レポートの雛形）。
- 検証: `cargo fmt --all -- --check` / `cargo clippy --all-targets -- -D warnings` / `cargo test`。CUDA 等は使わないので Mac で完結する。Windows 固有のコードは `cfg(windows)` 側で、Mac では型検査までしかできない。実機確認が要るときは Windows 端末で行う。
- 走査対象のパスやホスト名を含む出力 JSON・HTML はコミットしない。
- ブランチは 1 機能 1 枝 1 PR。main へ直接 push しない。merge は人間が行う。
