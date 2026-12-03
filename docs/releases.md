# 配布と更新

v0.2.0は実機受入試験待ちです。利用者の指定により、検証用の[v0.2.0-preview.2](https://github.com/sarulab-ou/SaruKey/releases/tag/v0.2.0-preview.2)をプレリリースとして配布します。正式版は実機合格後に公開します。v0.1.1は公開せず、既存のビルド成果物は過去の検証記録として保持します。

preview.2は、`6138eb94e9c872f38ee67fdec8aa787004278a9b`に記録した実装をコミット前に生成・検証した既存インストーラを使用します。公開準備で再ビルドは行いません。本体のバージョンは0.2.0です。プレリリースはアプリ内更新の対象外で、preview.1からの更新と同じ番号の正式版への切替はインストーラによる手動更新が必要です。

preview.2には、操作元からの接続先自動発見・共通キー接続と、通常ユーザーからのサービス認証の修正を追加しています。両PCへ同じインストーラを手動適用します。配布物は以下の別出力先に生成済みで、SHA-256を検証しています。公開済みpreview.1の配布物（`db555fd590e4096e230d72d164f996827d157ca8`の実装）は置換しません。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -Version 0.2.0 -OutputDirectory artifacts/local-discovery-0.2.0
```

## ビルド

Windows版.NET 10 SDKで、リポジトリのルートから実行します。

```powershell
$env:CI="true"
$env:PYTHONUTF8="1"
$env:PYTHONIOENCODING="utf-8"
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-setup.ps1
dotnet run --project tests/SaruKey.NetworkTests -c Release -- --large-transfer
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -Version 0.2.0
```

NSISは`-NsisPath`、`NSIS_PATH`、PATH、既定のインストール先を優先します。見つからない場合は固定版3.13をダウンロードし、固定SHA-256を照合して`artifacts/tools`へ配置します。初回のみネット接続が必要です。同梱.NETランタイムのライセンス・第三者通知も収録します。

バージョンは`Directory.Build.props`と一致させます。既存の出力先は上書きしません。再作成する場合は`-OutputDirectory`で`artifacts`内の別の出力先を指定します。

| `artifacts/local-discovery-0.2.0/`のpreview.2配布物 | 用途 |
|---|---|
| `SaruKey_0.2.0_x64-setup.exe` | 初回導入・手動更新・アプリ内更新に使う管理者インストーラ |
| `SHA256SUMS` | インストーラのSHA-256 |

サービス版で公開するのはこの2点です。ZIP置換は使用しません。未署名のため、チェックサム検証をコード署名の代わりとは扱いません。

## 導入と更新の動作

本体は`%ProgramFiles%\SaruKey`、機器設定は`%ProgramData%\SaruKey\Receiver`へ配置します。受信サービスはLocalServiceとサービスSID、監督サービスはLocalSystemで動作します。秘密鍵と信頼情報はサービス・管理者にアクセスを限定します。

「ヘルプ → 更新を確認…」は正式版のセットアップEXEとSHA256SUMSを取得し、内容とファイル名を検証します。起動直前にもSHA-256を検証し、書換えを禁止した状態でWindowsの管理者承認を求めます。承認をキャンセルした場合はサービスを停止しません。

昇格後のインストーラは、設定アプリの終了を待ち、既存ファイル・サービス設定・自身の登録情報を退避します。サービス停止、ファイル置換、起動・状態確認が完了すれば更新を確定します。失敗時は退避した内容へ復元します。秘密鍵・信頼情報を配布物に含めず、旧ユーザー鍵を機器の鍵へ自動転用しません。名称・番号・操作元などの設定は、管理者画面で確認して移行できます。

ファイアウォールはプライベート／ドメインのローカルネットワークだけを許可します。自動発見用に受信サービスのUDP 47123受信規則も登録し、更新の復元・削除の対象に含めます。Ctrl+Alt+Delete送信の許可は初期オフで、既存の制限設定を上書きしません。アンインストールでは自分のサービス・規則・ショートカットを削除し、設定を保持します。SAS許可値はSaruKeyが書き込んだ値のままの場合だけ復元します。

## 検証の範囲

通常テストは、TLS接続・再接続、入力世代、押下解除、IPCの認証・権限、保護画面中の共有停止、セットアップファイルの実置換・失敗時復元を検証します。セットアップ試験はGUIDで隔離した保存先とポリシーの判断ロジックを使用し、サービス・レジストリや利用者設定を変更しません。NSISの検証用インストーラはコンパイルしますが実行しません。

SCMへの実登録、LocalServiceでの証明書利用、ProgramFilesの実際のACL、ファイアウォール、保護画面での入力、サービス自身の更新は実機試験に残ります。自動テスト合格をこれらの動作保証と扱いません。[検証記録と受入項目](validation.md)に分けて記載します。

## 公開手順

1. 隔離したWindows 11 x64環境と別の操作元で、検証記録の実機受入項目を確認する。
2. 実施日・環境・結果・制約をREADMEと検証記録へ反映し、`docs/release-notes/0.2.0.md`の受入状態を更新する。
3. 自動テストとパッケージ化を実行し、インストーラとSHA256SUMSを照合する。
4. v0.2.0を公開し、公開後の配布物と「ヘルプ → 更新」の経路を確認する。

GitHub Actionsは正式版タグまたは明示的な手動実行でビルドします。正式公開はリリースノートに`実機受入: 合格`という独立した行がある場合だけ進みます。実機未確認の間は正式版タグ・正式リリースを公開しません。

検証用プレリリースは、明示的な公開依頼がある場合にだけ、検証済みのインストーラとSHA256SUMSを添付してGitHubのPrereleaseとして公開します。タグは`v0.2.0-preview.1`のように正式版と分け、リリースノートには実機未検証とアプリ内更新対象外であることを記載します。プレリリースタグは正式版ワークフローを起動しません。Git/ghは既定の`Ubuntu-24.04-WSL1`／`saru`を使用します。
