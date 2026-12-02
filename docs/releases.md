# 配布と更新

SaruKeyは、初回導入用のWindowsインストーラーと、アプリ内更新に使うZIPを同じビルドから作成します。配布物と変更内容は[v0.1.1リリース](https://github.com/sarulab-ou/SaruKey/releases/tag/v0.1.1)、利用者向けの手順は[README](../README.md)を参照してください。

## ローカルで配布物を作る

Windows版.NET 10 SDKを用意し、リポジトリのルートから実行します。

```powershell
$env:CI="true"
$env:PYTHONUTF8="1"
$env:PYTHONIOENCODING="utf-8"
dotnet build SaruKey.slnx -c Release
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test.ps1 -IncludeInstallerIntegration
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -Version 0.1.1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-setup.ps1
```

インストーラーはNSIS 3.13で検証しています。パッケージ化スクリプトは`-NsisPath`、`NSIS_PATH`、PATHや既定のインストール先にあるコンパイラーを優先します。利用可能なNSISがない場合、[Tauriで使われるNSIS 3.13の配布物](https://github.com/tauri-apps/binary-releases/releases/tag/nsis-3.13)を取得し、固定したSHA-256を照合して`artifacts/tools`へ配置します。この初回取得にはインターネット接続が必要です。

バージョンの既定値は`Directory.Build.props`です。リリース時にはこの値と指定するバージョンを一致させます。既存の出力フォルダーがある場合、パッケージ化は上書きせず停止します。再検証には`-OutputDirectory`で`artifacts`配下の別の出力先を指定できます。

標準の出力先は`artifacts/release-0.1.1/`です。

| 配布物 | 用途 |
|---|---|
| `SaruKey_0.1.1_x64-setup.exe` | 日本語・英語のNSISインストーラー。初回導入と手動更新に使用 |
| `SaruKey-0.1.1-win-x64.zip` | .NETランタイムを含むWindows x64版。アプリ内更新にも使用 |
| `SHA256SUMS` | 上記2ファイルのSHA-256。ファイル名は拡張子なし |

ZIP名と`SHA256SUMS`は既存の更新処理との契約です。インストーラーを追加しても変更しません。同梱.NETランタイムのライセンスと第三者通知は、配布物の`licenses/`へ含めます。チェックサムは配布物の整合性確認に使い、コード署名を代替するものではありません。

## インストーラーの動作

- 現在の利用者向けに`%LOCALAPPDATA%\Programs\SaruKey`へインストールします。保存先は固定で、管理者権限を要求しません。
- Windowsの表示言語に応じて日本語または英語で表示します。スタートメニューにショートカットを作成し、デスクトップのショートカットは任意です。
- .NETランタイムを同梱します。インストーラーの実行中に追加ダウンロードは行いません。
- インストール・手動更新・アンインストールの前に、SaruKeyをメニューの「終了」で終了します。閉じるボタンだけでは常駐を終了しません。
- アンインストールはWindowsのアプリ一覧から行います。`%LOCALAPPDATA%\SaruKey`の設定・証明書・受信キャッシュは、更新時もアンインストール時も保持します。
- 設定や端末の秘密鍵をインストーラー・ZIPへ含めません。

## 検証

通常のテストに加え、アプリ内更新の補助プロセスの検証には`-IncludeInstallerIntegration`を指定します。NSISインストーラーの検証は`scripts/test-setup.ps1`で行います。このスクリプトは専用のアプリ名・保存先・レジストリキーで小さなテスト用EXEを導入し、新規インストール・更新・アンインストール、起動中の拒否、バージョンの逆戻り防止、設定や無関係のファイルの保持を確認します。実際のSaruKeyの導入先・設定は使用しません。GitHub Actionsでも実行します。

100MBの実転送と転送中の入力確認は、次の追加試験で行います。

```powershell
dotnet run --project tests/SaruKey.NetworkTests -c Release -- --large-transfer
```

通信テストはWindowsの通常の利用者資格情報が使える環境で実行します。実行環境の制限によるSchannelの資格情報エラーは、TLSの検証を無効化して回避しません。

実機での受入確認には、インストーラーの初回導入・既存版への更新・アンインストール、ショートカット、設定の保持、アプリ内更新後の再起動を含めます。実機2台・4台のLAN、日本語IME、異なるDPI、スリープ・ロック復帰も確認対象です。自動テストと実機確認を区別し、実施結果と未確認事項を[検証記録](validation.md)に残します。

## アプリ内更新

「ヘルプ → 更新を確認…」はGitHubの最新正式版を確認します。利用者が承認した後にZIPを取得し、SHA-256の検証・展開を行います。適用時の改変を検出するファイル一覧を生成し、接続を停止してファイルを置き換え、再起動します。

置き換えるのはパッケージに含まれるファイルだけです。配布フォルダー全体を削除・移動せず、失敗時はバックアップから復元します。設定は本体の配布フォルダー外に保持します。インストーラーで導入した場所から起動した場合だけ、Windowsのアプリ一覧に登録したバージョンを起動時に更新します。

## 公開する際の手順

1. バージョン・README・検証記録を更新し、`docs/release-notes/<バージョン>.md`へリリース内容を記載する。配布物を作成して確認する。
2. 正式リリースにインストーラー、更新用ZIP、`SHA256SUMS`の3点を添付する。インストーラーだけではアプリ内更新に利用できない。
3. 公開した配布物のリンクとリリースノートをREADMEに反映する。
4. 既存版の「ヘルプ → 更新を確認…」から公開版への更新を確認する。

タグ・リリースの公開は明示的な依頼時にのみ行います。GitHub Actionsのリリースワークフローは、タグのpushや公開指定により実行します。ローカルで配布物を作成するだけでは公開しません。
