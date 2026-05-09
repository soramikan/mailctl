# mailctl

`mailctl` は、Postfix / Dovecot / OpenDKIM 構成で使う PostgreSQL 管理用CLIです。対象は次のスキーマです。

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

既存のハッシュを渡す例:

```bash
mailctl mailbox add info@example.com \
  --password-hash '{SHA512-CRYPT}$6$rounds=5000$...'
```

標準入力から平文パスワードを読み取り、`doveadm pw -s SHA512-CRYPT` でハッシュ化する例:

```bash
printf '%s' 'strong-password' | mailctl mailbox add info@example.com --password-stdin
```

管理コマンド:

```bash
mailctl mailbox list
mailctl mailbox list --domain example.com
mailctl mailbox list --all
mailctl mailbox show info@example.com
mailctl mailbox set-password info@example.com --password-hash '{SHA512-CRYPT}$6$...'
printf '%s' 'new-password' | mailctl mailbox set-password info@example.com --password-stdin
mailctl mailbox set-quota info@example.com --quota-bytes 2147483648
mailctl mailbox disable info@example.com
mailctl mailbox enable info@example.com
mailctl mailbox delete info@example.com --yes
```

`--password-stdin` は `doveadm` が `PATH` に必要です。シェル履歴やプロセス一覧への露出を避けたい場合は、事前に安全な方法でハッシュを作り、`--password-hash` で渡してください。

## エイリアス管理

```bash
mailctl alias list
mailctl alias list --domain example.com
mailctl alias list --all
mailctl alias add postmaster@example.com info@example.com
mailctl alias show postmaster@example.com
mailctl alias disable 1
mailctl alias enable 1
mailctl alias delete 1 --yes
```

`aliases` テーブルは同じ `source` に複数行を持てるため、更新と削除は安定した `id` で行います。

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
SELECT source || '@' || domains.name AS source,
       destination
FROM aliases
JOIN domains ON domains.id = aliases.domain_id
WHERE aliases.active = true AND domains.active = true;
```

`mailctl` 実行ユーザーには `mailadmin` 相当の書き込み権限が必要です。Postfix/Dovecot本体から使うDBユーザーは、共有手順どおり `mailreader` の読み取り権限だけに分けてください。
