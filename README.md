# Katala Fleet Diagnostics

フリートのシステム診断とディスク容量調査を一つの非公開 Git リポジトリで開発する。二つのツールは個別の Cargo マニフェストとロックファイルを使う。一つの PR で両ツールを変更できる。

## RSI System Analyzer

OS、機器、アプリ、プロセスの情報を収集し、秘匿化したスナップショットと再現可能な所見を出力する。対応 OS は Windows、macOS、Linux。

```sh
cargo +1.96.0 run --locked --manifest-path tools/rsi-system-analyzer/Cargo.toml -p rsi-cli -- scan --fast --format json
```

[仕様と検証](tools/rsi-system-analyzer/README.md)

## fleetdu

指定したディレクトリの容量を集計し、ローカルに JSON と HTML レポートを生成する。対応 OS は Windows と macOS。生成物にはパスやホスト名が含まれるため、ローカルで管理する。

```sh
cargo +1.96.0 run --locked --manifest-path tools/fleetdu/Cargo.toml -- --help
```

[使用方法](tools/fleetdu/README.md)

## 検証環境

内部 PR の Linux 検証はリポジトリ専用の使い捨て self-hosted ランナーで行う。RSI のテスト、レイヤー境界チェック、Gitleaks、Semgrep を実行する。

macOS と Windows は各ツールの手順でローカル検証する。対象リポジトリに専用ランナーを用意した環境では、`Desktop verification` を手動実行できる。macOS は `diagnostics-macos`、Windows は `diagnostics-windows` ラベルを使う。どちらも Rust 1.96.0、ripgrep、C コンパイラー、CMake を準備する。Windows の境界スクリプトは PowerShell で実行する。

## 取り込み元

| パッケージ | 取り込み元の固定コミット |
| --- | --- |
| RSI System Analyzer | [c957710](https://github.com/Nicolas0315/rsi-system-analyzer/tree/c9577100a4c8fa23fabd2e402d905f74fb0f80fe) |
| fleetdu | [8aa6a4a](https://github.com/Nicolas0315/fleetdu/tree/8aa6a4af9e4181ff15a933e3a26c82173d6b980d) |

過去のコミットとレビューは各取り込み元にある。RSI System Analyzer の MIT ライセンスは同パッケージ内にある。
