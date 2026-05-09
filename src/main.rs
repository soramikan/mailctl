use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use postgres::{Client, NoTls, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEFAULT_QUOTA_BYTES: i64 = 1_073_741_824;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Manage the PostgreSQL-backed virtual mail schema for Postfix and Dovecot"
)]
struct Cli {
    #[arg(long, global = true, help = "Emit a stable JSON envelope")]
    json: bool,

    #[arg(
        long,
        global = true,
        value_name = "URL",
        help = "PostgreSQL connection URL; overrides env and config"
    )]
    database_url: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(about = "Write ~/.config/mailctl/config.toml")]
    Init(InitArgs),
    #[command(about = "Check configuration, database connectivity, schema, and helper commands")]
    Doctor,
    #[command(about = "Manage virtual mail domains")]
    Domain {
        #[command(subcommand)]
        command: DomainCommands,
    },
    #[command(about = "Manage virtual mailboxes")]
    Mailbox {
        #[command(subcommand)]
        command: MailboxCommands,
    },
    #[command(name = "alias", about = "Manage virtual aliases")]
    Alias {
        #[command(subcommand)]
        command: AliasCommands,
    },
    #[command(about = "Run a read-only SELECT/WITH query and return rows")]
    Query(QueryArgs),
}

#[derive(Parser, Debug)]
struct InitArgs {
    #[arg(long, value_name = "URL", help = "PostgreSQL connection URL")]
    database_url: String,

    #[arg(long, help = "Overwrite an existing config file")]
    force: bool,
}

#[derive(Subcommand, Debug)]
enum DomainCommands {
    #[command(about = "List domains")]
    List {
        #[arg(long, help = "Include inactive domains")]
        all: bool,
    },
    #[command(about = "Show one domain")]
    Show { name: String },
    #[command(about = "Create a domain")]
    Add {
        name: String,
        #[arg(long, help = "Create the domain as inactive")]
        inactive: bool,
    },
    #[command(about = "Enable a domain")]
    Enable { name: String },
    #[command(about = "Disable a domain")]
    Disable { name: String },
    #[command(about = "Delete a domain and cascading mailboxes/aliases")]
    Delete {
        name: String,
        #[arg(long, help = "Confirm destructive deletion")]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum MailboxCommands {
    #[command(about = "List mailboxes")]
    List {
        #[arg(long, value_name = "DOMAIN", help = "Filter by domain")]
        domain: Option<String>,
        #[arg(long, help = "Include inactive mailboxes")]
        all: bool,
    },
    #[command(about = "Show one mailbox")]
    Show { email: String },
    #[command(about = "Create a mailbox")]
    Add {
        email: String,
        #[arg(long, value_name = "HASH", conflicts_with = "password_stdin")]
        password_hash: Option<String>,
        #[arg(
            long,
            help = "Read a plain password from stdin and hash it with doveadm"
        )]
        password_stdin: bool,
        #[arg(long, value_name = "BYTES", help = "Mailbox quota in bytes")]
        quota_bytes: Option<i64>,
        #[arg(long, help = "Create the mailbox as inactive")]
        inactive: bool,
    },
    #[command(about = "Replace a mailbox password hash")]
    SetPassword {
        email: String,
        #[arg(long, value_name = "HASH", conflicts_with = "password_stdin")]
        password_hash: Option<String>,
        #[arg(
            long,
            help = "Read a plain password from stdin and hash it with doveadm"
        )]
        password_stdin: bool,
    },
    #[command(about = "Set mailbox quota")]
    SetQuota {
        email: String,
        #[arg(long, value_name = "BYTES")]
        quota_bytes: i64,
    },
    #[command(about = "Enable a mailbox")]
    Enable { email: String },
    #[command(about = "Disable a mailbox")]
    Disable { email: String },
    #[command(about = "Delete a mailbox")]
    Delete {
        email: String,
        #[arg(long, help = "Confirm destructive deletion")]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AliasCommands {
    #[command(about = "List aliases")]
    List {
        #[arg(long, value_name = "DOMAIN", help = "Filter by domain")]
        domain: Option<String>,
        #[arg(long, help = "Include inactive aliases")]
        all: bool,
    },
    #[command(about = "Show aliases for a source address")]
    Show { source: String },
    #[command(about = "Create an alias")]
    Add {
        source: String,
        destination: String,
        #[arg(long, help = "Create the alias as inactive")]
        inactive: bool,
    },
    #[command(about = "Enable an alias by id")]
    Enable { id: i32 },
    #[command(about = "Disable an alias by id")]
    Disable { id: i32 },
    #[command(about = "Delete an alias by id")]
    Delete {
        id: i32,
        #[arg(long, help = "Confirm destructive deletion")]
        yes: bool,
    },
}

#[derive(Parser, Debug)]
struct QueryArgs {
    #[arg(value_name = "SQL", help = "Read-only SELECT or WITH query")]
    sql: String,
    #[arg(
        long,
        default_value_t = 100,
        value_name = "N",
        help = "Maximum rows returned"
    )]
    limit: i64,
}

#[derive(Debug)]
struct CommandOutput {
    text: String,
    data: Value,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct Config {
    database_url: Option<String>,
}

#[derive(Debug)]
struct ResolvedDatabaseUrl {
    value: String,
    source: &'static str,
}

#[derive(Debug, Serialize)]
struct Domain {
    id: i32,
    name: String,
    active: bool,
}

#[derive(Debug, Serialize)]
struct Mailbox {
    id: i32,
    email: String,
    domain: String,
    local_part: String,
    quota_bytes: Option<i64>,
    active: bool,
}

#[derive(Debug, Serialize)]
struct MailAlias {
    id: i32,
    source: String,
    destination: String,
    domain: String,
    local_part: String,
    active: bool,
}

fn main() {
    let cli = Cli::parse();
    let json_output = cli.json;

    match run(cli) {
        Ok(output) => {
            if json_output {
                println!("{}", json!({ "ok": true, "data": output.data }));
            } else {
                println!("{}", output.text);
            }
        }
        Err(error) => {
            if json_output {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": {
                            "message": error.to_string()
                        }
                    })
                );
            } else {
                eprintln!("error: {error:#}");
            }
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> Result<CommandOutput> {
    match cli.command {
        Commands::Init(args) => init_config(args),
        Commands::Doctor => run_doctor(cli.database_url),
        Commands::Domain { command } => {
            let mut client = connect(&cli.database_url)?;
            run_domain(&mut client, command)
        }
        Commands::Mailbox { command } => {
            let mut client = connect(&cli.database_url)?;
            run_mailbox(&mut client, command)
        }
        Commands::Alias { command } => {
            let mut client = connect(&cli.database_url)?;
            run_alias(&mut client, command)
        }
        Commands::Query(args) => {
            let mut client = connect(&cli.database_url)?;
            run_query(&mut client, args)
        }
    }
}

fn init_config(args: InitArgs) -> Result<CommandOutput> {
    let path = config_path()?;
    if path.exists() && !args.force {
        bail!(
            "{} already exists; pass --force to overwrite",
            path.display()
        );
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let config = Config {
        database_url: Some(args.database_url),
    };
    let rendered = toml::to_string_pretty(&config)?;
    fs::write(&path, rendered).with_context(|| format!("failed to write {}", path.display()))?;

    Ok(CommandOutput {
        text: format!("Wrote {}", path.display()),
        data: json!({
            "config_path": path,
            "database_url_saved": true
        }),
    })
}

fn run_doctor(database_url_arg: Option<String>) -> Result<CommandOutput> {
    let path = config_path()?;
    let config_exists = path.exists();
    let config_readable = config_exists && read_config().is_ok();
    let resolved = resolve_database_url(&database_url_arg).ok();

    let command_checks = json!({
        "psql": command_exists("psql"),
        "doveadm": command_exists("doveadm"),
        "postmap": command_exists("postmap"),
        "opendkim-genkey": command_exists("opendkim-genkey"),
    });

    let mut database = json!({
        "configured": resolved.is_some(),
        "source": resolved.as_ref().map(|r| r.source),
        "connected": false,
        "current_database": Value::Null,
        "current_user": Value::Null,
        "version": Value::Null,
        "schema": Value::Null,
        "error": Value::Null,
    });

    if let Some(resolved) = resolved {
        match Client::connect(&resolved.value, NoTls) {
            Ok(mut client) => {
                let info =
                    client.query_one("SELECT current_database(), current_user, version()", &[])?;
                let schema = schema_status(&mut client)?;
                database = json!({
                    "configured": true,
                    "source": resolved.source,
                    "connected": true,
                    "current_database": info.get::<_, String>(0),
                    "current_user": info.get::<_, String>(1),
                    "version": info.get::<_, String>(2),
                    "schema": schema,
                    "error": Value::Null,
                });
            }
            Err(error) => {
                database["error"] = json!(error.to_string());
            }
        }
    }

    let data = json!({
        "config_path": path,
        "config_exists": config_exists,
        "config_readable": config_readable,
        "database": database,
        "commands": command_checks,
    });

    Ok(CommandOutput {
        text: format_doctor(&data),
        data,
    })
}

fn run_domain(client: &mut Client, command: DomainCommands) -> Result<CommandOutput> {
    match command {
        DomainCommands::List { all } => {
            let domains = list_domains(client, all)?;
            Ok(CommandOutput {
                text: format_domains(&domains),
                data: json!(domains),
            })
        }
        DomainCommands::Show { name } => {
            let domain = get_domain(client, &normalize_domain(&name)?)?;
            Ok(CommandOutput {
                text: format_domains(std::slice::from_ref(&domain)),
                data: json!(domain),
            })
        }
        DomainCommands::Add { name, inactive } => {
            let name = normalize_domain(&name)?;
            let row = client.query_one(
                "INSERT INTO domains (name, active) VALUES ($1, $2) RETURNING id, name, active",
                &[&name, &(!inactive)],
            )?;
            let domain = row_to_domain(&row);
            Ok(CommandOutput {
                text: format!("Created domain {}", domain.name),
                data: json!(domain),
            })
        }
        DomainCommands::Enable { name } => update_domain_active(client, &name, true),
        DomainCommands::Disable { name } => update_domain_active(client, &name, false),
        DomainCommands::Delete { name, yes } => {
            if !yes {
                bail!("domain delete is destructive; pass --yes to confirm");
            }
            let name = normalize_domain(&name)?;
            let deleted = client.execute("DELETE FROM domains WHERE name = $1", &[&name])?;
            if deleted == 0 {
                bail!("domain not found: {name}");
            }
            Ok(CommandOutput {
                text: format!("Deleted domain {name}"),
                data: json!({ "deleted": deleted, "domain": name }),
            })
        }
    }
}

fn run_mailbox(client: &mut Client, command: MailboxCommands) -> Result<CommandOutput> {
    match command {
        MailboxCommands::List { domain, all } => {
            let domain = domain.map(|value| normalize_domain(&value)).transpose()?;
            let mailboxes = list_mailboxes(client, domain.as_deref(), all)?;
            Ok(CommandOutput {
                text: format_mailboxes(&mailboxes),
                data: json!(mailboxes),
            })
        }
        MailboxCommands::Show { email } => {
            let (local_part, domain) = parse_email(&email)?;
            let mailbox = get_mailbox(client, &local_part, &domain)?;
            Ok(CommandOutput {
                text: format_mailboxes(std::slice::from_ref(&mailbox)),
                data: json!(mailbox),
            })
        }
        MailboxCommands::Add {
            email,
            password_hash,
            password_stdin,
            quota_bytes,
            inactive,
        } => {
            let (local_part, domain) = parse_email(&email)?;
            let password_hash = resolve_password_hash(password_hash, password_stdin)?;
            let quota_bytes = quota_bytes.unwrap_or(DEFAULT_QUOTA_BYTES);
            validate_quota(quota_bytes)?;
            let row = client.query_opt(
                "INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_bytes, active)
                 SELECT id, $2, $3, $4, $5 FROM domains WHERE name = $1
                 RETURNING id,
                           local_part || '@' || $1 AS email,
                           $1 AS domain,
                           local_part,
                           quota_bytes,
                           active",
                &[
                    &domain,
                    &local_part,
                    &password_hash,
                    &quota_bytes,
                    &(!inactive),
                ],
            )?;
            let row = row.with_context(|| format!("domain not found: {domain}"))?;
            let mailbox = row_to_mailbox(&row);
            Ok(CommandOutput {
                text: format!("Created mailbox {}", mailbox.email),
                data: json!(mailbox),
            })
        }
        MailboxCommands::SetPassword {
            email,
            password_hash,
            password_stdin,
        } => {
            let (local_part, domain) = parse_email(&email)?;
            let password_hash = resolve_password_hash(password_hash, password_stdin)?;
            let row = client.query_opt(
                "UPDATE mailboxes
                 SET password_hash = $3
                 FROM domains
                 WHERE mailboxes.domain_id = domains.id
                   AND domains.name = $1
                   AND mailboxes.local_part = $2
                 RETURNING mailboxes.id,
                           mailboxes.local_part || '@' || domains.name AS email,
                           domains.name AS domain,
                           mailboxes.local_part,
                           mailboxes.quota_bytes,
                           mailboxes.active",
                &[&domain, &local_part, &password_hash],
            )?;
            let row = row.with_context(|| format!("mailbox not found: {email}"))?;
            let mailbox = row_to_mailbox(&row);
            Ok(CommandOutput {
                text: format!("Updated password for {}", mailbox.email),
                data: json!(mailbox),
            })
        }
        MailboxCommands::SetQuota { email, quota_bytes } => {
            validate_quota(quota_bytes)?;
            let (local_part, domain) = parse_email(&email)?;
            let row = client.query_opt(
                "UPDATE mailboxes
                 SET quota_bytes = $3
                 FROM domains
                 WHERE mailboxes.domain_id = domains.id
                   AND domains.name = $1
                   AND mailboxes.local_part = $2
                 RETURNING mailboxes.id,
                           mailboxes.local_part || '@' || domains.name AS email,
                           domains.name AS domain,
                           mailboxes.local_part,
                           mailboxes.quota_bytes,
                           mailboxes.active",
                &[&domain, &local_part, &quota_bytes],
            )?;
            let row = row.with_context(|| format!("mailbox not found: {email}"))?;
            let mailbox = row_to_mailbox(&row);
            Ok(CommandOutput {
                text: format!("Updated quota for {}", mailbox.email),
                data: json!(mailbox),
            })
        }
        MailboxCommands::Enable { email } => update_mailbox_active(client, &email, true),
        MailboxCommands::Disable { email } => update_mailbox_active(client, &email, false),
        MailboxCommands::Delete { email, yes } => {
            if !yes {
                bail!("mailbox delete is destructive; pass --yes to confirm");
            }
            let (local_part, domain) = parse_email(&email)?;
            let deleted = client.execute(
                "DELETE FROM mailboxes
                 USING domains
                 WHERE mailboxes.domain_id = domains.id
                   AND domains.name = $1
                   AND mailboxes.local_part = $2",
                &[&domain, &local_part],
            )?;
            if deleted == 0 {
                bail!("mailbox not found: {email}");
            }
            Ok(CommandOutput {
                text: format!("Deleted mailbox {email}"),
                data: json!({ "deleted": deleted, "email": email }),
            })
        }
    }
}

fn run_alias(client: &mut Client, command: AliasCommands) -> Result<CommandOutput> {
    match command {
        AliasCommands::List { domain, all } => {
            let domain = domain.map(|value| normalize_domain(&value)).transpose()?;
            let aliases = list_aliases(client, domain.as_deref(), all)?;
            Ok(CommandOutput {
                text: format_aliases(&aliases),
                data: json!(aliases),
            })
        }
        AliasCommands::Show { source } => {
            let (local_part, domain) = parse_email(&source)?;
            let aliases = show_aliases(client, &local_part, &domain)?;
            Ok(CommandOutput {
                text: format_aliases(&aliases),
                data: json!(aliases),
            })
        }
        AliasCommands::Add {
            source,
            destination,
            inactive,
        } => {
            let destination = destination.trim().to_string();
            if destination.is_empty() {
                bail!("destination must not be empty");
            }
            let (local_part, domain) = parse_email(&source)?;
            let row = client.query_opt(
                "INSERT INTO aliases (domain_id, source, destination, active)
                 SELECT id, $2, $3, $4 FROM domains WHERE name = $1
                 RETURNING id,
                           source || '@' || $1 AS source,
                           destination,
                           $1 AS domain,
                           source AS local_part,
                           active",
                &[&domain, &local_part, &destination, &(!inactive)],
            )?;
            let row = row.with_context(|| format!("domain not found: {domain}"))?;
            let alias = row_to_alias(&row);
            Ok(CommandOutput {
                text: format!("Created alias {} -> {}", alias.source, alias.destination),
                data: json!(alias),
            })
        }
        AliasCommands::Enable { id } => update_alias_active(client, id, true),
        AliasCommands::Disable { id } => update_alias_active(client, id, false),
        AliasCommands::Delete { id, yes } => {
            if !yes {
                bail!("alias delete is destructive; pass --yes to confirm");
            }
            let deleted = client.execute("DELETE FROM aliases WHERE id = $1", &[&id])?;
            if deleted == 0 {
                bail!("alias not found: {id}");
            }
            Ok(CommandOutput {
                text: format!("Deleted alias {id}"),
                data: json!({ "deleted": deleted, "id": id }),
            })
        }
    }
}

fn run_query(client: &mut Client, args: QueryArgs) -> Result<CommandOutput> {
    if args.limit < 1 {
        bail!("--limit must be greater than zero");
    }

    let sql = normalize_read_only_sql(&args.sql)?;
    let wrapped_sql = format!(
        "SELECT COALESCE(json_agg(row_to_json(mailctl_limited)), '[]'::json)
         FROM (
           SELECT * FROM ({sql}) AS mailctl_query
           LIMIT {}
         ) AS mailctl_limited",
        args.limit
    );

    client.batch_execute("BEGIN READ ONLY")?;
    let query_result = client.query_one(&wrapped_sql, &[]);
    let rollback_result = client.batch_execute("ROLLBACK");
    rollback_result?;

    let row = query_result?;
    let rows: Value = row.get(0);
    Ok(CommandOutput {
        text: serde_json::to_string_pretty(&rows)?,
        data: json!({
            "rows": rows,
            "limit": args.limit,
        }),
    })
}

fn connect(database_url_arg: &Option<String>) -> Result<Client> {
    let resolved = resolve_database_url(database_url_arg)?;
    Client::connect(&resolved.value, NoTls)
        .with_context(|| format!("failed to connect to database from {}", resolved.source))
}

fn resolve_database_url(database_url_arg: &Option<String>) -> Result<ResolvedDatabaseUrl> {
    if let Some(value) = database_url_arg {
        return Ok(ResolvedDatabaseUrl {
            value: value.clone(),
            source: "flag",
        });
    }

    if let Ok(value) = env::var("MAILCTL_DATABASE_URL") {
        if !value.trim().is_empty() {
            return Ok(ResolvedDatabaseUrl {
                value,
                source: "env",
            });
        }
    }

    let config = read_config()?;
    if let Some(value) = config.database_url {
        if !value.trim().is_empty() {
            return Ok(ResolvedDatabaseUrl {
                value,
                source: "config",
            });
        }
    }

    bail!("database URL not configured; set MAILCTL_DATABASE_URL or run mailctl init")
}

fn read_config() -> Result<Config> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(Config::default());
    }

    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

fn config_path() -> Result<PathBuf> {
    if let Ok(path) = env::var("MAILCTL_CONFIG") {
        if !path.trim().is_empty() {
            return Ok(PathBuf::from(path));
        }
    }

    if let Ok(config_home) = env::var("XDG_CONFIG_HOME") {
        if !config_home.trim().is_empty() {
            return Ok(Path::new(&config_home).join("mailctl").join("config.toml"));
        }
    }

    let home = env::var("HOME").context("HOME is not set")?;
    Ok(Path::new(&home)
        .join(".config")
        .join("mailctl")
        .join("config.toml"))
}

fn schema_status(client: &mut Client) -> Result<Value> {
    let objects = [
        "domains",
        "mailboxes",
        "aliases",
        "postfix_domains",
        "postfix_mailboxes",
        "postfix_aliases",
    ];
    let mut checks = serde_json::Map::new();
    for object in objects {
        let row = client.query_one(
            "SELECT to_regclass($1)::text",
            &[&format!("public.{object}")],
        )?;
        let exists = row.get::<_, Option<String>>(0).is_some();
        checks.insert(object.to_string(), json!(exists));
    }
    Ok(Value::Object(checks))
}

fn list_domains(client: &mut Client, all: bool) -> Result<Vec<Domain>> {
    let rows = if all {
        client.query("SELECT id, name, active FROM domains ORDER BY name", &[])?
    } else {
        client.query(
            "SELECT id, name, active FROM domains WHERE active = true ORDER BY name",
            &[],
        )?
    };
    Ok(rows.iter().map(row_to_domain).collect())
}

fn get_domain(client: &mut Client, name: &str) -> Result<Domain> {
    let row = client.query_opt(
        "SELECT id, name, active FROM domains WHERE name = $1",
        &[&name],
    )?;
    row.map(|row| row_to_domain(&row))
        .with_context(|| format!("domain not found: {name}"))
}

fn update_domain_active(client: &mut Client, name: &str, active: bool) -> Result<CommandOutput> {
    let name = normalize_domain(name)?;
    let row = client.query_opt(
        "UPDATE domains SET active = $2 WHERE name = $1 RETURNING id, name, active",
        &[&name, &active],
    )?;
    let row = row.with_context(|| format!("domain not found: {name}"))?;
    let domain = row_to_domain(&row);
    Ok(CommandOutput {
        text: format!(
            "{} domain {}",
            if active { "Enabled" } else { "Disabled" },
            domain.name
        ),
        data: json!(domain),
    })
}

fn list_mailboxes(client: &mut Client, domain: Option<&str>, all: bool) -> Result<Vec<Mailbox>> {
    let rows = client.query(
        "SELECT mailboxes.id,
                mailboxes.local_part || '@' || domains.name AS email,
                domains.name AS domain,
                mailboxes.local_part,
                mailboxes.quota_bytes,
                mailboxes.active
         FROM mailboxes
         JOIN domains ON domains.id = mailboxes.domain_id
         WHERE ($1::text IS NULL OR domains.name = $1)
           AND ($2::boolean = true OR mailboxes.active = true)
         ORDER BY domains.name, mailboxes.local_part",
        &[&domain, &all],
    )?;
    Ok(rows.iter().map(row_to_mailbox).collect())
}

fn get_mailbox(client: &mut Client, local_part: &str, domain: &str) -> Result<Mailbox> {
    let row = client.query_opt(
        "SELECT mailboxes.id,
                mailboxes.local_part || '@' || domains.name AS email,
                domains.name AS domain,
                mailboxes.local_part,
                mailboxes.quota_bytes,
                mailboxes.active
         FROM mailboxes
         JOIN domains ON domains.id = mailboxes.domain_id
         WHERE domains.name = $1 AND mailboxes.local_part = $2",
        &[&domain, &local_part],
    )?;
    row.map(|row| row_to_mailbox(&row))
        .with_context(|| format!("mailbox not found: {local_part}@{domain}"))
}

fn update_mailbox_active(client: &mut Client, email: &str, active: bool) -> Result<CommandOutput> {
    let (local_part, domain) = parse_email(email)?;
    let row = client.query_opt(
        "UPDATE mailboxes
         SET active = $3
         FROM domains
         WHERE mailboxes.domain_id = domains.id
           AND domains.name = $1
           AND mailboxes.local_part = $2
         RETURNING mailboxes.id,
                   mailboxes.local_part || '@' || domains.name AS email,
                   domains.name AS domain,
                   mailboxes.local_part,
                   mailboxes.quota_bytes,
                   mailboxes.active",
        &[&domain, &local_part, &active],
    )?;
    let row = row.with_context(|| format!("mailbox not found: {email}"))?;
    let mailbox = row_to_mailbox(&row);
    Ok(CommandOutput {
        text: format!(
            "{} mailbox {}",
            if active { "Enabled" } else { "Disabled" },
            mailbox.email
        ),
        data: json!(mailbox),
    })
}

fn list_aliases(client: &mut Client, domain: Option<&str>, all: bool) -> Result<Vec<MailAlias>> {
    let rows = client.query(
        "SELECT aliases.id,
                aliases.source || '@' || domains.name AS source,
                aliases.destination,
                domains.name AS domain,
                aliases.source AS local_part,
                aliases.active
         FROM aliases
         JOIN domains ON domains.id = aliases.domain_id
         WHERE ($1::text IS NULL OR domains.name = $1)
           AND ($2::boolean = true OR aliases.active = true)
         ORDER BY domains.name, aliases.source, aliases.destination, aliases.id",
        &[&domain, &all],
    )?;
    Ok(rows.iter().map(row_to_alias).collect())
}

fn show_aliases(client: &mut Client, local_part: &str, domain: &str) -> Result<Vec<MailAlias>> {
    let rows = client.query(
        "SELECT aliases.id,
                aliases.source || '@' || domains.name AS source,
                aliases.destination,
                domains.name AS domain,
                aliases.source AS local_part,
                aliases.active
         FROM aliases
         JOIN domains ON domains.id = aliases.domain_id
         WHERE domains.name = $1 AND aliases.source = $2
         ORDER BY aliases.destination, aliases.id",
        &[&domain, &local_part],
    )?;
    Ok(rows.iter().map(row_to_alias).collect())
}

fn update_alias_active(client: &mut Client, id: i32, active: bool) -> Result<CommandOutput> {
    let row = client.query_opt(
        "UPDATE aliases
         SET active = $2
         FROM domains
         WHERE aliases.domain_id = domains.id
           AND aliases.id = $1
         RETURNING aliases.id,
                   aliases.source || '@' || domains.name AS source,
                   aliases.destination,
                   domains.name AS domain,
                   aliases.source AS local_part,
                   aliases.active",
        &[&id, &active],
    )?;
    let row = row.with_context(|| format!("alias not found: {id}"))?;
    let alias = row_to_alias(&row);
    Ok(CommandOutput {
        text: format!(
            "{} alias {} -> {}",
            if active { "Enabled" } else { "Disabled" },
            alias.source,
            alias.destination
        ),
        data: json!(alias),
    })
}

fn row_to_domain(row: &Row) -> Domain {
    Domain {
        id: row.get("id"),
        name: row.get("name"),
        active: row.get("active"),
    }
}

fn row_to_mailbox(row: &Row) -> Mailbox {
    Mailbox {
        id: row.get("id"),
        email: row.get("email"),
        domain: row.get("domain"),
        local_part: row.get("local_part"),
        quota_bytes: row.get("quota_bytes"),
        active: row.get("active"),
    }
}

fn row_to_alias(row: &Row) -> MailAlias {
    MailAlias {
        id: row.get("id"),
        source: row.get("source"),
        destination: row.get("destination"),
        domain: row.get("domain"),
        local_part: row.get("local_part"),
        active: row.get("active"),
    }
}

fn resolve_password_hash(password_hash: Option<String>, password_stdin: bool) -> Result<String> {
    match (password_hash, password_stdin) {
        (Some(hash), false) => {
            let hash = hash.trim().to_string();
            if hash.is_empty() {
                bail!("--password-hash must not be empty");
            }
            Ok(hash)
        }
        (None, true) => {
            let password = read_stdin_secret()?;
            hash_password_with_doveadm(&password)
        }
        (None, false) => bail!("pass --password-hash or --password-stdin"),
        (Some(_), true) => bail!("pass only one of --password-hash or --password-stdin"),
    }
}

fn read_stdin_secret() -> Result<String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("failed to read password from stdin")?;
    let password = input.trim_end_matches(['\r', '\n']).to_string();
    if password.is_empty() {
        bail!("stdin password must not be empty");
    }
    Ok(password)
}

fn hash_password_with_doveadm(password: &str) -> Result<String> {
    if !command_exists("doveadm") {
        bail!("doveadm is not on PATH; pass --password-hash instead");
    }

    let output = ProcessCommand::new("doveadm")
        .args(["pw", "-s", "SHA512-CRYPT", "-p", password])
        .output()
        .context("failed to run doveadm pw")?;

    if !output.status.success() {
        bail!(
            "doveadm pw failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let hash = String::from_utf8(output.stdout)
        .context("doveadm output was not valid UTF-8")?
        .trim()
        .to_string();
    if hash.is_empty() {
        bail!("doveadm returned an empty hash");
    }
    Ok(hash)
}

fn normalize_domain(name: &str) -> Result<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        bail!("domain must not be empty");
    }
    if name.contains('@') || name.contains('/') || name.contains(char::is_whitespace) {
        bail!("invalid domain: {name}");
    }
    Ok(name)
}

fn parse_email(email: &str) -> Result<(String, String)> {
    let email = email.trim();
    let (local_part, domain) = email
        .split_once('@')
        .with_context(|| format!("email address must contain @: {email}"))?;
    let local_part = local_part.trim();
    if local_part.is_empty() {
        bail!("local part must not be empty");
    }
    if local_part.contains('/') || local_part.contains(char::is_whitespace) {
        bail!("invalid local part: {local_part}");
    }
    Ok((local_part.to_string(), normalize_domain(domain)?))
}

fn validate_quota(quota_bytes: i64) -> Result<()> {
    if quota_bytes < 0 {
        bail!("quota bytes must not be negative");
    }
    Ok(())
}

fn normalize_read_only_sql(sql: &str) -> Result<String> {
    let sql = sql.trim().trim_end_matches(';').trim();
    if sql.is_empty() {
        bail!("query must not be empty");
    }
    if sql.contains(';') {
        bail!("query must contain only one statement");
    }
    let first_word = sql
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if first_word != "select" && first_word != "with" {
        bail!("query must start with SELECT or WITH");
    }
    Ok(sql.to_string())
}

fn command_exists(command: &str) -> bool {
    let Some(path) = env::var_os("PATH") else {
        return false;
    };

    env::split_paths(&path).any(|dir| dir.join(command).is_file())
}

fn format_doctor(data: &Value) -> String {
    let database = &data["database"];
    let mut lines = vec![
        format!(
            "Config path: {}",
            data["config_path"].as_str().unwrap_or("")
        ),
        format!(
            "Config exists: {}",
            data["config_exists"].as_bool().unwrap_or(false)
        ),
        format!(
            "Config readable: {}",
            data["config_readable"].as_bool().unwrap_or(false)
        ),
        format!(
            "Database configured: {}",
            database["configured"].as_bool().unwrap_or(false)
        ),
        format!(
            "Database source: {}",
            database["source"].as_str().unwrap_or("missing")
        ),
        format!(
            "Database connected: {}",
            database["connected"].as_bool().unwrap_or(false)
        ),
    ];

    if let Some(error) = database["error"].as_str() {
        lines.push(format!("Database error: {error}"));
    }

    if let Some(schema) = database["schema"].as_object() {
        lines.push("Schema:".to_string());
        for (name, exists) in schema {
            lines.push(format!("  {name}: {}", exists.as_bool().unwrap_or(false)));
        }
    }

    if let Some(commands) = data["commands"].as_object() {
        lines.push("Commands:".to_string());
        for (name, exists) in commands {
            lines.push(format!("  {name}: {}", exists.as_bool().unwrap_or(false)));
        }
    }

    lines.join("\n")
}

fn format_domains(domains: &[Domain]) -> String {
    if domains.is_empty() {
        return "No domains found.".to_string();
    }
    let mut lines = vec!["id\tname\tactive".to_string()];
    for domain in domains {
        lines.push(format!("{}\t{}\t{}", domain.id, domain.name, domain.active));
    }
    lines.join("\n")
}

fn format_mailboxes(mailboxes: &[Mailbox]) -> String {
    if mailboxes.is_empty() {
        return "No mailboxes found.".to_string();
    }
    let mut lines = vec!["id\temail\tquota_bytes\tactive".to_string()];
    for mailbox in mailboxes {
        let quota = mailbox
            .quota_bytes
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        lines.push(format!(
            "{}\t{}\t{}\t{}",
            mailbox.id, mailbox.email, quota, mailbox.active
        ));
    }
    lines.join("\n")
}

fn format_aliases(aliases: &[MailAlias]) -> String {
    if aliases.is_empty() {
        return "No aliases found.".to_string();
    }
    let mut lines = vec!["id\tsource\tdestination\tactive".to_string()];
    for alias in aliases {
        lines.push(format!(
            "{}\t{}\t{}\t{}",
            alias.id, alias.source, alias.destination, alias.active
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_email_normalizes_domain_only() {
        let (local, domain) = parse_email("Info@Example.COM.").unwrap();
        assert_eq!(local, "Info");
        assert_eq!(domain, "example.com");
    }

    #[test]
    fn parse_email_rejects_missing_at() {
        assert!(parse_email("info.example.com").is_err());
    }

    #[test]
    fn normalize_read_only_sql_accepts_select_with_trailing_semicolon() {
        assert_eq!(
            normalize_read_only_sql(" SELECT 1; ").unwrap(),
            "SELECT 1".to_string()
        );
    }

    #[test]
    fn normalize_read_only_sql_rejects_multiple_statements() {
        assert!(normalize_read_only_sql("SELECT 1; SELECT 2").is_err());
    }

    #[test]
    fn normalize_read_only_sql_rejects_writes() {
        assert!(normalize_read_only_sql("DELETE FROM domains").is_err());
    }
}
