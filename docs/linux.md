# Ubuntu Desktopをslaveとして使う

Ubuntu Desktop 24.04 LTS x64の物理コンソールを対象にした検証版です。Windowsのmasterから、ログイン後のデスクトップと起動後のGDMログイン画面のキーボード・マウス操作を目的としています。受信はsystemdで起動し、GDMとWaylandの設定には手を加えません。Ubuntuの実機での再起動直後のログイン操作とロック解除は検証待ちです。

v0.2.11には、Ubuntu 24.04のXfce/X11向けのマウス修正が含まれます。実機確認はv0.2.10を基にしたローカル修正版で行い、ログイン後のマウス移動・クリック・スクロールと、サービス再起動後の自動再接続を確認しました。OS再起動後、ログイン前の画面、Waylandでの動作は未検証です。

Linux側は1画面に対応し、クリップボード・ファイル共有、Ctrl + Alt + Deleteの特別送信、画面転送は利用できません。Linux PCに接続した画面を見ながら操作します。ディスクの起動前認証は対象外です。

## 初回登録

1. Windowsのmasterで「平文TCP（暗号化なし）」をオンにし、「接続を開始」を選びます。同じプライベートLANに2台を接続し、Windowsの設定画面に表示された64桁の「このPCの確認用指紋」と共通キーを確認します。
2. Ubuntuにログインした状態で、検証用アーカイブを展開します。次のコマンドで依存パッケージとサービスを導入します。

   ```sh
   sudo apt install acl libevdev2
   cd SaruKey-linux-x64
   sudo sh install.sh
   ```

3. Ubuntuの画面サイズを指定します。`1920x1080`は例です。端末の質問にWindowsの指紋と同じ共通キーを入力します。

   ```sh
   sudo -u sarukey-linux /opt/sarukey-linux/SaruKey.Linux configure 1920x1080
   sudo systemctl start sarukey-linux.service
   sudo systemctl kill --kill-whom=main --signal=SIGUSR1 sarukey-linux.service
   ```

4. 5分以内にWindowsで「slaveを探す…」を押し、Ubuntuを選んでPC 2〜4の番号を割り当てます。検索が届かない場合は「IPアドレスで接続…」を使えます。UbuntuでUFWを使っている場合は、WindowsがいるLANからのUDP 47123を許可してください。
5. Ctrl + Alt + 2〜4またはPCボタンでUbuntuに切り替え、Ctrl + Alt + 1でWindowsに戻ります。初回登録後は登録済みのWindowsから再接続できます。GDM上の試験では、物理キーボードで操作に戻れる状態で実施してください。

Linux slaveは平文TCPで接続します。端末を認証し、入力の改ざんを検知します。ログイン時の打鍵も暗号化されないため、信頼できるプライベートLANで使います。Linux側では、初回設定で指定した指紋と一致するmasterだけを、管理者が明示的に開いた5分間に登録できます。登録は1件通過すると受付を閉じます。起動時に開くのは既存の登録を使った接続の待受です。ログイン情報は保存しません。

## 状態確認と停止

```sh
systemctl status sarukey-linux.service sarukey-linux-input.service
sudo journalctl -u sarukey-linux.service -u sarukey-linux-input.service -n 80
sudo systemctl stop sarukey-linux.service
```

解像度やWindowsの指紋を変更するときは、受信サービスを停止してから`configure`を実行し、サービスを再開します。変更しない入力項目はEnterで引き継げます。Windowsの指紋を変更すると、次回接続に新たな登録受付が必要です。

X11でキーボードは使えるのにポインターが動かない場合は、`xinput list --long "SaruKey Virtual Pointer"`で移動軸を確認できます。テレビ用Ubuntuでは、公開版v0.2.10で`Rel X/Y`、修正版で`Abs X/Y`と`Mode: absolute`を確認しました。

以前のLinux検証版から移行するときは、旧版を削除して新版を導入します。保存済みの指紋、共通キー、端末登録を引き継ぎ、通信方式は平文TCPになります。

削除は配布フォルダで`sudo sh uninstall.sh`を実行します。受信設定と端末登録は`/var/lib/sarukey-linux`に保持します。

## ビルド

Linux x64の.NET 10 SDKで、リポジトリのルートから`sh scripts/package-linux.sh`を実行します。自己完結型のアプリとsystemdの定義を含むアーカイブを`artifacts/`へ出力します。

Linuxで`dotnet run --project tests/SaruKey.LinuxTests -c Release`を実行すると、`libevdev2`を使って仮想マウスの軸宣言も検証します。仮想入力デバイスの登録には`/dev/uinput`が必要ですが、このテストはlibevdevのメモリ内のデバイス定義を検査するため、管理者権限やデスクトップは不要です。 [libevdevの軸宣言API](https://www.freedesktop.org/software/libevdev/doc/latest/group__kernel.html)

受信プロセスはネットワーク通信と端末登録を担当し、入力専用プロセスはアクセス権を限定したUnixソケットから入力イベントを受け取ります。入力専用プロセスはLinuxのuinputを使い、ネットワーク接続を持ちません。接続の切断、受信プロセスの終了、ローカル入力通信のタイムアウトでは押下状態を解放します。 [uinputの仕様](https://docs.kernel.org/input/uinput.html) · [systemdのサービス権限設定](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
