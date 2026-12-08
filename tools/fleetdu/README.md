# fleetdu

並列ディレクトリ走査で容量を集計し、JSON と HDGraph 風の同心円 HTML を出す Rust 製ツール。

```bash
# 1 台分を走査 (macOS はデータボリューム全体、ファイルシステム境界はまたがない)
fleetdu scan /System/Volumes/Data --host my-mac -o my-mac.json --html my-mac.html

# Windows は複数ドライブをまとめて走査できる
fleetdu.exe scan C:\ D:\ --host rtx4090 -o rtx4090.json

# 複数台の JSON を 1 枚の HTML にまとめる
fleetdu report my-mac.json rtx4090.json -o fleet.html
```

## GPUI 用の容量サマリー

`fleetdu scan --summary ./workspace` は走査終了時の Unix ミリ秒、割当バイト、ファイル数、ディレクトリ数、読み取りエラー数、カテゴリ別の割当バイトと該当ディレクトリ数を JSON で出力します。スキーマは `fleetdu.storage-summary.v1` です。カテゴリは原票と同じ外側の分類で集計し、対象がない場合は空配列になります。エラーがある場合の容量は読み取れた範囲の合計です。

`--out` を指定すると同じサマリーをファイルへ書きます。サマリーと `--html` は併用できません。

## 数え方

- macOS は `getattrlistbulk` でディレクトリ内の属性を一括取得し、割り当て済みサイズで数える。ハードリンクは (dev, inode) で一度だけ数える。APFS クローンは区別しないので二重に数える。
- Windows は列挙時の属性を使い、ハードリンクはファイル ID で重複を除く（全ファイルのハンドルを開くので `--approx-links` で `\Windows` 配下だけに絞れる）。疎・圧縮・WOF 圧縮ファイルは `GetCompressedFileSizeW` の実サイズ、OneDrive などクラウドだけにあるファイルは 0 とする。
- シンボリックリンク、ジャンクションはたどらない。
- 出力 JSON のツリーは全体の `--min-frac`（既定 0.02%）未満のディレクトリを `(N small dirs)` にまとめる。

## HTML レポート

ホスト切り替え、ボリュームの使用率、クリックで掘り下げられる同心円マップ、再生成できるディレクトリ（node_modules、Rust target、venv、キャッシュ、`CACHEDIR.TAG` 付きなど）の一覧、更新日時別・拡張子別の集計、大きいファイル上位を表示する。外部への通信は Google Fonts の読み込みだけ。
