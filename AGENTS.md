# Katala Fleet Diagnostics の作業規約

- 各ツールの `AGENTS.md` に従う。RSI のスナップショットや AI パケットへ fleetdu の生のパスやホスト名を取り込まない。
- 走査結果、ホスト名、実際のパス、認証情報をコミットしない。CLI の検証には合成ディレクトリと合成ラベルを使う。
- Rust 1.96.0 でツールごとに `cargo fmt --all --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo test --locked` を実行する。RSI の全 feature、workspace、境界チェックは既存規約に従う。
