# mailctl

`mailctl` は、Postfix / Dovecot / OpenDKIM 構成で使う管理用CLIです。仮想メールボックス管理はPostgreSQL、OpenDKIM管理はローカルの設定ファイルを対象にします。

- `domains(id, name, active)`
- `mailboxes(id, domain_id, local_part, password_hash, quota_bytes, active)`
- `aliases(id, domain_id, source, destination, active)`
- `postfix_domains`, `postfix_mailboxes`, `postfix_aliases` ビュー

Linuxユーザーを増やさず、`vmail` ユーザーとPostgreSQL上の仮想ドメイン、メールボックス、エイリアスを管理する前提です。

## インストール

```bash
cargo build --release
install -Dm755 target/release/mailctl ~/.local/bin/mailctl
```

`~/.local/bin` が `PATH` に入っていることを確認してください。

```bash
command -v mailctl
mailctl --help
```

## DB接続設定

接続先は次の順で解決されます。

1. `--database-url`
2. `MAILCTL_DATABASE_URL`
3. `~/.config/mailctl/config.toml`

設定ファイルを作る例:

```bash
mailctl init --database-url 'postgres://mailadmin:password@127.0.0.1/mailserver'
```

`~/.config/mailctl/config.toml` の例:

```toml
database_url = "postgres://mailadmin:password@127.0.0.1:5432/mailserver"
```

手動で作成する場合:

```bash
mkdir -p ~/.config/mailctl
chmod 700 ~/.config/mailctl
printf '%s\n' 'database_url = "postgres://mailadmin:password@127.0.0.1:5432/mailserver"' \
  > ~/.config/mailctl/config.toml
chmod 600 ~/.config/mailctl/config.toml
```

一時的に環境変数だけで使う例:

```bash
export MAILCTL_DATABASE_URL='postgres://mailadmin:password@127.0.0.1/mailserver'
```

## ヘルスチェック

```bash
mailctl doctor
mailctl --json doctor
```

`doctor` はDB接続、対象テーブル/ビュー、補助コマンド `psql` / `doveadm` / `postmap` / `opendkim-genkey` の有無を確認します。`--json` の成功形は次のエンベロープです。

```json
{
  "ok": true,
  "data": {}
}
```

失敗時は次の形です。

```json
{
  "ok": false,
  "error": {
    "message": "error text"
  }
}
```

DB URLやパスワードはJSON出力に含めません。

## ドメイン管理

```bash
mailctl domain list
mailctl domain list --all
mailctl domain add example.com
mailctl domain show example.com
mailctl domain disable example.com
mailctl domain enable example.com
mailctl domain delete example.com --yes
```

`delete` は `domains` の `ON DELETE CASCADE` により、紐づく `mailboxes` と `aliases` も削除します。通常は `disable` を使ってください。

## メールボックス管理

メールボックスのパスワードはDovecot用ハッシュとして保存します。
`mailbox add` と `mailbox set-password` で `--password-hash` / `--password-stdin` を指定しない場合は、端末でパスワードを2回入力し、一致した場合だけ `doveadm pw -s SHA512-CRYPT` でハッシュ化して登録・更新します。
DBには `{SHA512-CRYPT}$6$...` の形式で保存します。

既存のハッシュを渡す例:

```bash
mailctl mailbox add info@example.com \
  --password-hash '{SHA512-CRYPT}$6$rounds=5000$...'
```

`--password-hash` に `$6$...` だけを渡した場合も、保存前に `{SHA512-CRYPT}` を補います。

端末で2回入力して作成・更新する例:

```bash
mailctl mailbox add info@example.com
mailctl mailbox set-password info@example.com
```

標準入力から平文パスワードを読み取り、`doveadm pw -s SHA512-CRYPT` でハッシュ化する例:

```bash
printf '%s' 'strong-password' | mailctl mailbox add info@example.com --password-stdin
```

ハッシュだけを生成する例:

```bash
mailctl mailbox hash-password
printf '%s' 'strong-password' | mailctl mailbox hash-password --password-stdin
```

管理コマンド:

```bash
mailctl mailbox list
mailctl mailbox list --domain example.com
mailctl mailbox list --all
mailctl mailbox show info@example.com
mailctl mailbox set-password info@example.com --password-hash '{SHA512-CRYPT}$6$...'
printf '%s' 'new-password' | mailctl mailbox set-password info@example.com --password-stdin
mailctl mailbox hash-password
mailctl mailbox set-quota info@example.com --quota-bytes 2147483648
mailctl mailbox disable info@example.com
mailctl mailbox enable info@example.com
mailctl mailbox delete info@example.com --yes
```

平文パスワードのハッシュ生成には `doveadm` が `PATH` に必要です。`mailbox hash-password` で事前に安全な方法でハッシュを作り、`--password-hash` で渡すこともできます。

## エイリアス管理

```bash
mailctl alias list
mailctl alias list --domain example.com
mailctl alias list --all
mailctl alias add postmaster@example.com info@example.com
mailctl alias add staff@example.com info@example.com admin@example.com
mailctl alias add @example.com info@example.com
mailctl alias add '*@example.com' info@example.com
mailctl alias show postmaster@example.com
mailctl alias show @example.com
mailctl alias disable 1
mailctl alias enable 1
mailctl alias delete 1 --yes
```

`alias add` は宛先を複数渡すと同じ `source` に対して複数行を作成します。`aliases` テーブルは同じ `source` に複数行を持てるため、更新と削除は安定した `id` で行います。
キャッチオールは `@example.com` または `*@example.com` で指定します。DBには `source = ''` として保存され、Postfix向けビューでは `@example.com` として出力します。

## OpenDKIM管理

OpenDKIMはDBではなく、ローカルの `KeyTable`, `SigningTable`, `TrustedHosts` と鍵ファイルで管理します。既定の場所は次の通りです。

```text
/etc/opendkim/KeyTable
/etc/opendkim/SigningTable
/etc/opendkim/TrustedHosts
/etc/opendkim/keys/<domain>/<selector>.private
/etc/opendkim/keys/<domain>/<selector>.txt
```

別のディレクトリで管理する場合は、各コマンドに `--config-dir` や `--keys-dir` を指定します。

### TrustedHosts

TrustedHostsを確認・追加・削除する例:

```bash
mailctl opendkim trusted-host list
mailctl opendkim trusted-host add mail.example.com
mailctl opendkim trusted-host add 203.0.113.10
mailctl opendkim trusted-host delete 203.0.113.10 --yes
```

書き込み前に変更後のファイル内容だけ確認する場合:

```bash
mailctl opendkim trusted-host add mail.example.com --dry-run
```

### DKIM鍵生成

`opendkim-genkey` を使って鍵を生成し、`KeyTable` と `SigningTable` を更新します。

```bash
sudo mailctl opendkim key generate example.com \
  --selector mail \
  --keys-dir /etc/opendkim/keys \
  --config-dir /etc/opendkim \
  --chown opendkim:opendkim
```

生成先:

```text
/etc/opendkim/keys/example.com/mail.private
/etc/opendkim/keys/example.com/mail.txt
```

既存ファイルを上書きする場合は `--force` を付けます。鍵ファイルだけ生成してテーブルを更新しない場合は `--no-tables` を使います。事前確認だけなら `--dry-run` を使います。

既存の鍵を `KeyTable` と `SigningTable` に登録する場合:

```bash
mailctl opendkim key add example.com \
  --selector mail \
  --private-key-path /etc/opendkim/keys/example.com/mail.private \
  --dns-txt 'v=DKIM1; k=rsa; p=PUBLIC_KEY'
```

公開鍵だけを渡すこともできます。

```bash
mailctl opendkim key add example.com \
  --selector mail \
  --private-key-path /etc/opendkim/keys/example.com/mail.private \
  --public-key 'PUBLIC_KEY'
```

`key add` は `KeyTable` / `SigningTable` に加えて、秘密鍵パスと同じ場所の `.txt` ファイルも作成または更新します。上の例では `/etc/opendkim/keys/example.com/mail.txt` が対象です。

鍵の確認とDNS TXT出力:

```bash
mailctl opendkim key list
mailctl opendkim key show example.com --selector mail
mailctl opendkim key dns example.com --selector mail
mailctl opendkim key delete example.com --selector mail --yes
```

`key dns` の出力例:

```text
mail._domainkey.example.com TXT "v=DKIM1; k=rsa; p=PUBLIC_KEY"
```

### OpenDKIM設定ファイル確認

現在の `KeyTable`, `SigningTable`, `TrustedHosts` をまとめて表示します。

```bash
mailctl opendkim render-config --config-dir /etc/opendkim
```

`/etc/opendkim.conf` では次のように参照します。

```ini
KeyTable                /etc/opendkim/KeyTable
SigningTable            refile:/etc/opendkim/SigningTable
ExternalIgnoreList      /etc/opendkim/TrustedHosts
InternalHosts           /etc/opendkim/TrustedHosts
```

## 読み取り専用SQL

高水準コマンドで足りない確認には `query` を使えます。

```bash
mailctl query 'SELECT * FROM postfix_mailboxes ORDER BY email' --limit 50
mailctl --json query 'SELECT domain FROM postfix_domains ORDER BY domain'
```

`query` は `SELECT` または `WITH` で始まる単一ステートメントだけを受け付け、PostgreSQLの `BEGIN READ ONLY` 内で実行します。

## JSON利用例

```bash
mailctl --json domain list
mailctl --json mailbox show info@example.com
mailctl --json alias add abuse@example.com info@example.com
mailctl --json opendkim key list
```

成功時の `data` はコマンドごとの結果です。リスト系は配列、作成/更新/表示は単一オブジェクトを返します。

## 前提スキーマ

このCLIは以下のビュー名と列名に依存します。

```sql
CREATE VIEW postfix_domains AS
SELECT name AS domain
FROM domains
WHERE active = true;

CREATE VIEW postfix_mailboxes AS
SELECT local_part || '@' || domains.name AS email,
       domains.name || '/' || local_part || '/' AS maildir
FROM mailboxes
JOIN domains ON domains.id = mailboxes.domain_id
WHERE mailboxes.active = true AND domains.active = true;

CREATE VIEW postfix_aliases AS
SELECT CASE
           WHEN source = '' THEN '@' || domains.name
           ELSE source || '@' || domains.name
       END AS source,
       destination
FROM aliases
JOIN domains ON domains.id = aliases.domain_id
WHERE aliases.active = true AND domains.active = true;
```

PostgreSQLを使うコマンドでは、`mailctl` 実行ユーザーに `mailadmin` 相当の書き込み権限が必要です。Postfix/Dovecot本体から使うDBユーザーは、共有手順どおり `mailreader` の読み取り権限だけに分けてください。

OpenDKIMのローカルファイルを書き換えるコマンドでは、対象ファイルへ書き込めるOS権限が必要です。通常は `/etc/opendkim` 配下を編集するため `sudo` で実行します。
