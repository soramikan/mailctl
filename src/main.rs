use std::env;
use std::fs;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use postgres::{Client, NoTls, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEFAULT_QUOTA_BYTES: i64 = 1_073_741_824;
const DEFAULT_OPENDKIM_KEYS_DIR: &str = "/etc/opendkim/keys";
const DEFAULT_OPENDKIM_CONFIG_DIR: &str = "/etc/opendkim";
const DEFAULT_DKIM_SELECTOR: &str = "mail";
const DEFAULT_DKIM_BITS: u16 = 2048;
const DOVECOT_SHA512_CRYPT_PREFIX: &str = "{SHA512-CRYPT}";

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Manage Postfix/Dovecot PostgreSQL mail data and local OpenDKIM files"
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
    #[command(
        name = "opendkim",
        about = "Manage local OpenDKIM keys, KeyTable, SigningTable, and TrustedHosts"
    )]
    OpenDkim {
        #[command(subcommand)]
        command: OpenDkimCommands,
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
        #[arg(
            long,
            value_name = "HASH",
            conflicts_with = "password_stdin",
            help = "Use an existing SHA512-CRYPT hash; $6$ hashes are stored with {SHA512-CRYPT}"
        )]
        password_hash: Option<String>,
        #[arg(
            long,
            help = "Read one plain password from stdin and hash it with doveadm"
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
        #[arg(
            long,
            value_name = "HASH",
            conflicts_with = "password_stdin",
            help = "Use an existing SHA512-CRYPT hash; $6$ hashes are stored with {SHA512-CRYPT}"
        )]
        password_hash: Option<String>,
        #[arg(
            long,
            help = "Read one plain password from stdin and hash it with doveadm"
        )]
        password_stdin: bool,
    },
    #[command(about = "Generate a Dovecot SHA512-CRYPT password hash")]
    HashPassword {
        #[arg(
            long,
            help = "Read one plain password from stdin instead of prompting twice"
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
        #[arg(
            value_name = "DESTINATION",
            required = true,
            num_args = 1..,
            help = "Destination address; repeat positionally to create multiple aliases"
        )]
        destinations: Vec<String>,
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

#[derive(Subcommand, Debug)]
enum OpenDkimCommands {
    #[command(about = "Manage DKIM keys")]
    Key {
        #[command(subcommand)]
        command: DkimKeyCommands,
    },
    #[command(name = "trusted-host", about = "Manage OpenDKIM TrustedHosts entries")]
    TrustedHost {
        #[command(subcommand)]
        command: TrustedHostCommands,
    },
    #[command(
        name = "render-config",
        about = "Print local KeyTable, SigningTable, and TrustedHosts"
    )]
    RenderConfig(RenderOpenDkimConfigArgs),
}

#[derive(Subcommand, Debug)]
enum DkimKeyCommands {
    #[command(about = "List DKIM keys")]
    List {
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
        #[arg(long, value_name = "DOMAIN", help = "Filter by domain")]
        domain: Option<String>,
    },
    #[command(about = "Show one DKIM key")]
    Show {
        domain: String,
        #[arg(long, default_value = DEFAULT_DKIM_SELECTOR)]
        selector: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
    },
    #[command(about = "Add or replace local KeyTable and SigningTable entries")]
    Add {
        domain: String,
        #[arg(long, default_value = DEFAULT_DKIM_SELECTOR)]
        selector: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
        #[arg(long, value_name = "PATH")]
        private_key_path: PathBuf,
        #[arg(long, value_name = "TXT", conflicts_with = "public_key")]
        dns_txt: Option<String>,
        #[arg(long, value_name = "KEY", conflicts_with = "dns_txt")]
        public_key: Option<String>,
        #[arg(long, help = "Show table changes without writing files")]
        dry_run: bool,
    },
    #[command(about = "Generate a DKIM key and update local OpenDKIM tables")]
    Generate {
        domain: String,
        #[arg(long, default_value = DEFAULT_DKIM_SELECTOR)]
        selector: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_KEYS_DIR)]
        keys_dir: PathBuf,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
        #[arg(long, default_value_t = DEFAULT_DKIM_BITS)]
        bits: u16,
        #[arg(long, help = "Overwrite existing key files")]
        force: bool,
        #[arg(
            long,
            value_name = "USER:GROUP",
            help = "Run chown for generated key files"
        )]
        chown: Option<String>,
        #[arg(
            long,
            help = "Generate key files without updating KeyTable or SigningTable"
        )]
        no_tables: bool,
        #[arg(
            long,
            help = "Show intended paths and table changes without writing files"
        )]
        dry_run: bool,
    },
    #[command(about = "Remove local KeyTable and SigningTable entries")]
    Delete {
        domain: String,
        #[arg(long, default_value = DEFAULT_DKIM_SELECTOR)]
        selector: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
        #[arg(long, help = "Confirm deletion")]
        yes: bool,
        #[arg(long, help = "Show table changes without writing files")]
        dry_run: bool,
    },
    #[command(about = "Print the DNS TXT record for a DKIM key")]
    Dns {
        domain: String,
        #[arg(long, default_value = DEFAULT_DKIM_SELECTOR)]
        selector: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum TrustedHostCommands {
    #[command(about = "List TrustedHosts entries")]
    List {
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
    },
    #[command(about = "Add a TrustedHosts entry")]
    Add {
        host: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
        #[arg(long, help = "Show file changes without writing")]
        dry_run: bool,
    },
    #[command(about = "Delete a TrustedHosts entry")]
    Delete {
        host: String,
        #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
        config_dir: PathBuf,
        #[arg(long, help = "Confirm deletion")]
        yes: bool,
        #[arg(long, help = "Show file changes without writing")]
        dry_run: bool,
    },
}

#[derive(Parser, Debug)]
struct RenderOpenDkimConfigArgs {
    #[arg(long, value_name = "DIR", default_value = DEFAULT_OPENDKIM_CONFIG_DIR)]
    config_dir: PathBuf,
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

#[derive(Debug, Serialize)]
struct DkimKey {
    id: i32,
    domain: String,
    selector: String,
    key_name: String,
    private_key_path: String,
    public_key: String,
    dns_txt: String,
    active: bool,
}

#[derive(Debug, Serialize)]
struct TrustedHost {
    id: i32,
    host: String,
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
            if matches!(command, MailboxCommands::HashPassword { .. }) {
                run_mailbox_hash_password(command)
            } else {
                let mut client = connect(&cli.database_url)?;
                run_mailbox(&mut client, command)
            }
        }
        Commands::Alias { command } => {
            let mut client = connect(&cli.database_url)?;
            run_alias(&mut client, command)
        }
        Commands::OpenDkim { command } => run_opendkim(command),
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

fn run_mailbox_hash_password(command: MailboxCommands) -> Result<CommandOutput> {
    let MailboxCommands::HashPassword { password_stdin } = command else {
        unreachable!("only mailbox hash-password is handled without a database connection");
    };
    let password = if password_stdin {
        read_stdin_secret()?
    } else {
        read_confirmed_password_from_tty()?
    };
    let password_hash = hash_password_with_doveadm(&password)?;
    Ok(CommandOutput {
        text: password_hash.clone(),
        data: json!({
            "scheme": "SHA512-CRYPT",
            "password_hash": password_hash
        }),
    })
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
        MailboxCommands::HashPassword { .. } => {
            unreachable!("hash-password is handled before opening a database connection")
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
            let (local_part, domain) = parse_alias_source(&source)?;
            let aliases = show_aliases(client, &local_part, &domain)?;
            Ok(CommandOutput {
                text: format_aliases(&aliases),
                data: json!(aliases),
            })
        }
        AliasCommands::Add {
            source,
            destinations,
            inactive,
        } => {
            let destinations = normalize_alias_destinations(destinations)?;
            let (local_part, domain) = parse_alias_source(&source)?;
            let domain_id = get_domain(client, &domain)?.id;
            let mut aliases = Vec::with_capacity(destinations.len());
            let mut transaction = client.transaction()?;
            for destination in destinations {
                let row = transaction.query_one(
                    "INSERT INTO aliases (domain_id, source, destination, active)
                     VALUES ($1, $2, $3, $4)
                     RETURNING id,
                               CASE
                                 WHEN source = '' THEN '@' || $5
                                 ELSE source || '@' || $5
                               END AS source,
                               destination,
                               $5 AS domain,
                               source AS local_part,
                               active",
                    &[&domain_id, &local_part, &destination, &(!inactive), &domain],
                )?;
                aliases.push(row_to_alias(&row));
            }
            transaction.commit()?;
            let text = if aliases.len() == 1 {
                let alias = aliases.first().expect("alias must exist");
                format!("Created alias {} -> {}", alias.source, alias.destination)
            } else {
                format!(
                    "Created {} aliases for {}",
                    aliases.len(),
                    aliases
                        .first()
                        .map(|alias| alias.source.as_str())
                        .unwrap_or(source.as_str())
                )
            };
            let data = if aliases.len() == 1 {
                json!(aliases.first().expect("alias must exist"))
            } else {
                json!(aliases)
            };
            Ok(CommandOutput { text, data })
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

fn run_opendkim(command: OpenDkimCommands) -> Result<CommandOutput> {
    match command {
        OpenDkimCommands::Key { command } => run_dkim_key(command),
        OpenDkimCommands::TrustedHost { command } => run_trusted_host(command),
        OpenDkimCommands::RenderConfig(args) => render_opendkim_config(args),
    }
}

fn run_dkim_key(command: DkimKeyCommands) -> Result<CommandOutput> {
    match command {
        DkimKeyCommands::List { config_dir, domain } => {
            let domain = domain.map(|value| normalize_domain(&value)).transpose()?;
            let keys = list_local_dkim_keys(&config_dir, domain.as_deref())?;
            Ok(CommandOutput {
                text: format_dkim_keys(&keys),
                data: json!(keys),
            })
        }
        DkimKeyCommands::Show {
            domain,
            selector,
            config_dir,
        } => {
            let domain = normalize_domain(&domain)?;
            let selector = normalize_selector(&selector)?;
            let key = get_local_dkim_key(&config_dir, &domain, &selector)?;
            Ok(CommandOutput {
                text: format_dkim_keys(std::slice::from_ref(&key)),
                data: json!(key),
            })
        }
        DkimKeyCommands::Add {
            domain,
            selector,
            config_dir,
            private_key_path,
            dns_txt,
            public_key,
            dry_run,
        } => {
            let domain = normalize_domain(&domain)?;
            let selector = normalize_selector(&selector)?;
            let key_material = resolve_dkim_material(dns_txt, public_key)?;
            let key = dkim_key_from_material(
                &domain,
                &selector,
                &private_key_path,
                &key_material.public_key,
                &key_material.dns_txt,
            );
            let dns_file = write_dkim_txt_record(
                &private_key_path,
                &domain,
                &selector,
                &key_material.dns_txt,
                dry_run,
            )?;
            let update = upsert_local_dkim_tables(&config_dir, &key, dry_run)?;
            Ok(CommandOutput {
                text: if dry_run {
                    format!("Would add DKIM key {} for {}", key.selector, key.domain)
                } else {
                    format!("Added DKIM key {} for {}", key.selector, key.domain)
                },
                data: json!({ "key": key, "dns_file": dns_file, "tables": update }),
            })
        }
        DkimKeyCommands::Generate {
            domain,
            selector,
            keys_dir,
            config_dir,
            bits,
            force,
            chown,
            no_tables,
            dry_run,
        } => generate_dkim_key(
            &domain,
            &selector,
            &keys_dir,
            &config_dir,
            bits,
            force,
            chown,
            no_tables,
            dry_run,
        ),
        DkimKeyCommands::Delete {
            domain,
            selector,
            config_dir,
            yes,
            dry_run,
        } => {
            if !yes && !dry_run {
                bail!("DKIM key delete edits local tables; pass --yes to confirm");
            }
            let domain = normalize_domain(&domain)?;
            let selector = normalize_selector(&selector)?;
            let update = delete_local_dkim_table_entries(&config_dir, &domain, &selector, dry_run)?;
            Ok(CommandOutput {
                text: if dry_run {
                    format!("Would delete DKIM table entries {selector} for {domain}")
                } else {
                    format!("Deleted DKIM table entries {selector} for {domain}")
                },
                data: update,
            })
        }
        DkimKeyCommands::Dns {
            domain,
            selector,
            config_dir,
        } => {
            let domain = normalize_domain(&domain)?;
            let selector = normalize_selector(&selector)?;
            let key = get_local_dkim_key(&config_dir, &domain, &selector)?;
            if key.dns_txt.is_empty() {
                bail!(
                    "DNS TXT value was not found; expected a .txt file next to {}",
                    key.private_key_path
                );
            }
            let record = format_dkim_dns_record(&key);
            Ok(CommandOutput {
                text: record.clone(),
                data: json!({
                    "domain": key.domain,
                    "selector": key.selector,
                    "name": key.key_name,
                    "value": key.dns_txt,
                    "record": record,
                }),
            })
        }
    }
}

fn run_trusted_host(command: TrustedHostCommands) -> Result<CommandOutput> {
    match command {
        TrustedHostCommands::List { config_dir } => {
            let hosts = list_local_trusted_hosts(&config_dir)?;
            Ok(CommandOutput {
                text: format_trusted_hosts(&hosts),
                data: json!(hosts),
            })
        }
        TrustedHostCommands::Add {
            host,
            config_dir,
            dry_run,
        } => {
            let host = normalize_trusted_host(&host)?;
            let update = upsert_local_trusted_host(&config_dir, &host, dry_run)?;
            Ok(CommandOutput {
                text: if dry_run {
                    format!("Would add TrustedHosts entry {host}")
                } else {
                    format!("Added TrustedHosts entry {host}")
                },
                data: update,
            })
        }
        TrustedHostCommands::Delete {
            host,
            config_dir,
            yes,
            dry_run,
        } => {
            if !yes && !dry_run {
                bail!("TrustedHosts delete edits a local file; pass --yes to confirm");
            }
            let host = normalize_trusted_host(&host)?;
            let update = delete_local_trusted_host(&config_dir, &host, dry_run)?;
            Ok(CommandOutput {
                text: if dry_run {
                    format!("Would delete TrustedHosts entry {host}")
                } else {
                    format!("Deleted TrustedHosts entry {host}")
                },
                data: update,
            })
        }
    }
}

fn generate_dkim_key(
    domain: &str,
    selector: &str,
    keys_dir: &Path,
    config_dir: &Path,
    bits: u16,
    force: bool,
    chown: Option<String>,
    no_tables: bool,
    dry_run: bool,
) -> Result<CommandOutput> {
    if bits < 1024 {
        bail!("--bits must be at least 1024");
    }
    let domain = normalize_domain(domain)?;
    let selector = normalize_selector(selector)?;
    let chown = chown
        .map(|value| normalize_chown_spec(&value))
        .transpose()?;
    let key_dir = keys_dir.join(&domain);
    let private_key_path = key_dir.join(format!("{selector}.private"));
    let txt_path = key_dir.join(format!("{selector}.txt"));

    if dry_run {
        let planned_key = dkim_key_from_material(
            &domain,
            &selector,
            &private_key_path,
            "PUBLIC_KEY",
            "v=DKIM1; k=rsa; p=PUBLIC_KEY",
        );
        let planned_update = if no_tables {
            Value::Null
        } else {
            upsert_local_dkim_tables(config_dir, &planned_key, true)?
        };
        return Ok(CommandOutput {
            text: format!(
                "Would run opendkim-genkey for {domain} selector {selector} into {}",
                key_dir.display()
            ),
            data: json!({
                "dry_run": true,
                "domain": domain,
                "selector": selector,
                "bits": bits,
                "key_dir": key_dir,
                "private_key_path": private_key_path,
                "txt_path": txt_path,
                "table_update": !no_tables,
                "tables": planned_update,
            }),
        });
    }

    if !command_exists("opendkim-genkey") {
        bail!("opendkim-genkey is not on PATH");
    }

    if !force && (private_key_path.exists() || txt_path.exists()) {
        bail!(
            "key files already exist under {}; pass --force to overwrite",
            key_dir.display()
        );
    }

    fs::create_dir_all(&key_dir)
        .with_context(|| format!("failed to create {}", key_dir.display()))?;
    set_directory_permissions(&key_dir)?;

    let mut command = ProcessCommand::new("opendkim-genkey");
    command
        .arg("-b")
        .arg(bits.to_string())
        .arg("-s")
        .arg(&selector)
        .arg("-d")
        .arg(&domain)
        .arg("-D")
        .arg(&key_dir);

    let output = command.output().context("failed to run opendkim-genkey")?;
    if !output.status.success() {
        bail!(
            "opendkim-genkey failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    set_private_key_permissions(&private_key_path)?;
    if let Some(chown) = chown.as_deref() {
        chown_generated_key_files(chown, &private_key_path, &txt_path)?;
    }

    let txt_content = fs::read_to_string(&txt_path)
        .with_context(|| format!("failed to read {}", txt_path.display()))?;
    let key_material = parse_opendkim_txt(&txt_content)?;

    let table_update = if no_tables {
        Value::Null
    } else {
        let key = dkim_key_from_material(
            &domain,
            &selector,
            &private_key_path,
            &key_material.public_key,
            &key_material.dns_txt,
        );
        upsert_local_dkim_tables(config_dir, &key, false)?
    };

    let record = format!(
        "{} TXT \"{}\"",
        dkim_key_name(&domain, &selector),
        key_material.dns_txt
    );
    Ok(CommandOutput {
        text: format!(
            "Generated DKIM key for {domain}\nPrivate key: {}\nDNS TXT: {record}",
            private_key_path.display()
        ),
        data: json!({
            "domain": domain,
            "selector": selector,
            "bits": bits,
            "private_key_path": private_key_path,
            "txt_path": txt_path,
            "dns_record": record,
            "public_key": key_material.public_key,
            "tables": table_update,
        }),
    })
}

fn render_opendkim_config(args: RenderOpenDkimConfigArgs) -> Result<CommandOutput> {
    let paths = opendkim_paths(&args.config_dir);
    let files = [
        (
            "KeyTable",
            paths.key_table.clone(),
            read_file_or_empty(&paths.key_table)?,
        ),
        (
            "SigningTable",
            paths.signing_table.clone(),
            read_file_or_empty(&paths.signing_table)?,
        ),
        (
            "TrustedHosts",
            paths.trusted_hosts.clone(),
            read_file_or_empty(&paths.trusted_hosts)?,
        ),
    ];

    let text = files
        .iter()
        .map(|(name, path, content)| format!("== {} ({}) ==\n{}", name, path.display(), content))
        .collect::<Vec<_>>()
        .join("\n");
    let data = files
        .iter()
        .map(|(name, path, content)| {
            json!({
                "name": name,
                "path": path,
                "content": content,
            })
        })
        .collect::<Vec<_>>();

    Ok(CommandOutput {
        text,
        data: json!({ "config_dir": args.config_dir, "files": data }),
    })
}

#[derive(Debug)]
struct OpenDkimPaths {
    key_table: PathBuf,
    signing_table: PathBuf,
    trusted_hosts: PathBuf,
}

fn opendkim_paths(config_dir: &Path) -> OpenDkimPaths {
    OpenDkimPaths {
        key_table: config_dir.join("KeyTable"),
        signing_table: config_dir.join("SigningTable"),
        trusted_hosts: config_dir.join("TrustedHosts"),
    }
}

fn list_local_dkim_keys(config_dir: &Path, domain_filter: Option<&str>) -> Result<Vec<DkimKey>> {
    let paths = opendkim_paths(config_dir);
    let lines = read_lines_if_exists(&paths.key_table)?;
    let mut keys = Vec::new();

    for (index, raw_line) in lines.iter().enumerate() {
        let Some(line) = active_line(raw_line) else {
            continue;
        };
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 2 {
            continue;
        }
        let key_name = fields[0].to_string();
        let parts = fields[1].splitn(3, ':').collect::<Vec<_>>();
        if parts.len() != 3 {
            continue;
        }
        let domain = parts[0].to_string();
        if let Some(filter) = domain_filter {
            if domain != filter {
                continue;
            }
        }
        let selector = parts[1].to_string();
        let private_key_path = parts[2].to_string();
        let (public_key, dns_txt) =
            read_dkim_txt_for_private_key(Path::new(&private_key_path)).unwrap_or_default();
        keys.push(DkimKey {
            id: (index + 1) as i32,
            domain,
            selector,
            key_name,
            private_key_path,
            public_key,
            dns_txt,
            active: true,
        });
    }

    Ok(keys)
}

fn get_local_dkim_key(config_dir: &Path, domain: &str, selector: &str) -> Result<DkimKey> {
    list_local_dkim_keys(config_dir, Some(domain))?
        .into_iter()
        .find(|key| key.selector == selector)
        .with_context(|| {
            format!(
                "DKIM key not found in {}: {selector} for {domain}",
                opendkim_paths(config_dir).key_table.display()
            )
        })
}

fn dkim_key_from_material(
    domain: &str,
    selector: &str,
    private_key_path: &Path,
    public_key: &str,
    dns_txt: &str,
) -> DkimKey {
    DkimKey {
        id: 0,
        domain: domain.to_string(),
        selector: selector.to_string(),
        key_name: dkim_key_name(domain, selector),
        private_key_path: private_key_path.to_string_lossy().to_string(),
        public_key: public_key.to_string(),
        dns_txt: dns_txt.to_string(),
        active: true,
    }
}

fn upsert_local_dkim_tables(config_dir: &Path, key: &DkimKey, dry_run: bool) -> Result<Value> {
    let paths = opendkim_paths(config_dir);
    let key_line = format!(
        "{} {}:{}:{}",
        key.key_name, key.domain, key.selector, key.private_key_path
    );
    let signing_line = format!("*@{} {}", key.domain, key.key_name);

    let key_table = upsert_config_line(
        read_lines_if_exists(&paths.key_table)?,
        |line| {
            active_line(line)
                .is_some_and(|line| line.split_whitespace().next() == Some(key.key_name.as_str()))
        },
        key_line,
    );
    let signing_pattern = format!("*@{}", key.domain);
    let signing_table = upsert_config_line(
        read_lines_if_exists(&paths.signing_table)?,
        |line| {
            let Some(line) = active_line(line) else {
                return false;
            };
            let fields = line.split_whitespace().collect::<Vec<_>>();
            fields
                .first()
                .is_some_and(|field| *field == signing_pattern.as_str())
                || fields
                    .get(1)
                    .is_some_and(|field| *field == key.key_name.as_str())
        },
        signing_line,
    );

    if !dry_run {
        write_lines(&paths.key_table, &key_table)?;
        write_lines(&paths.signing_table, &signing_table)?;
    }

    Ok(json!({
        "dry_run": dry_run,
        "key_table": {
            "path": paths.key_table,
            "content": join_lines(&key_table),
        },
        "signing_table": {
            "path": paths.signing_table,
            "content": join_lines(&signing_table),
        }
    }))
}

fn delete_local_dkim_table_entries(
    config_dir: &Path,
    domain: &str,
    selector: &str,
    dry_run: bool,
) -> Result<Value> {
    let paths = opendkim_paths(config_dir);
    let key_name = dkim_key_name(domain, selector);
    let key_table = remove_config_lines(read_lines_if_exists(&paths.key_table)?, |line| {
        active_line(line)
            .is_some_and(|line| line.split_whitespace().next() == Some(key_name.as_str()))
    });
    let signing_pattern = format!("*@{domain}");
    let signing_table = remove_config_lines(read_lines_if_exists(&paths.signing_table)?, |line| {
        let Some(line) = active_line(line) else {
            return false;
        };
        let fields = line.split_whitespace().collect::<Vec<_>>();
        fields
            .first()
            .is_some_and(|field| *field == signing_pattern.as_str())
            || fields
                .get(1)
                .is_some_and(|field| *field == key_name.as_str())
    });

    if !dry_run {
        write_lines(&paths.key_table, &key_table)?;
        write_lines(&paths.signing_table, &signing_table)?;
    }

    Ok(json!({
        "dry_run": dry_run,
        "key_table": {
            "path": paths.key_table,
            "content": join_lines(&key_table),
        },
        "signing_table": {
            "path": paths.signing_table,
            "content": join_lines(&signing_table),
        }
    }))
}

fn list_local_trusted_hosts(config_dir: &Path) -> Result<Vec<TrustedHost>> {
    let paths = opendkim_paths(config_dir);
    let lines = read_lines_if_exists(&paths.trusted_hosts)?;
    Ok(lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            active_line(line).map(|host| TrustedHost {
                id: (index + 1) as i32,
                host: host.to_string(),
                active: true,
            })
        })
        .collect())
}

fn upsert_local_trusted_host(config_dir: &Path, host: &str, dry_run: bool) -> Result<Value> {
    let paths = opendkim_paths(config_dir);
    let lines = upsert_config_line(
        read_lines_if_exists(&paths.trusted_hosts)?,
        |line| active_line(line) == Some(host),
        host.to_string(),
    );
    if !dry_run {
        write_lines(&paths.trusted_hosts, &lines)?;
    }
    Ok(json!({
        "dry_run": dry_run,
        "trusted_hosts": {
            "path": paths.trusted_hosts,
            "content": join_lines(&lines),
        }
    }))
}

fn delete_local_trusted_host(config_dir: &Path, host: &str, dry_run: bool) -> Result<Value> {
    let paths = opendkim_paths(config_dir);
    let lines = remove_config_lines(read_lines_if_exists(&paths.trusted_hosts)?, |line| {
        active_line(line) == Some(host)
    });
    if !dry_run {
        write_lines(&paths.trusted_hosts, &lines)?;
    }
    Ok(json!({
        "dry_run": dry_run,
        "trusted_hosts": {
            "path": paths.trusted_hosts,
            "content": join_lines(&lines),
        }
    }))
}

fn read_dkim_txt_for_private_key(private_key_path: &Path) -> Result<(String, String)> {
    let txt_path = dkim_txt_path_for_private_key(private_key_path);
    let content = fs::read_to_string(&txt_path)
        .with_context(|| format!("failed to read {}", txt_path.display()))?;
    let material = parse_opendkim_txt(&content)?;
    Ok((material.public_key, material.dns_txt))
}

fn write_dkim_txt_record(
    private_key_path: &Path,
    domain: &str,
    selector: &str,
    dns_txt: &str,
    dry_run: bool,
) -> Result<Value> {
    let txt_path = dkim_txt_path_for_private_key(private_key_path);
    let content = format!(
        "{} IN TXT ( \"{}\" )\n",
        dkim_key_name(domain, selector),
        dns_txt
    );
    if !dry_run {
        if let Some(parent) = txt_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        fs::write(&txt_path, &content)
            .with_context(|| format!("failed to write {}", txt_path.display()))?;
    }
    Ok(json!({
        "dry_run": dry_run,
        "path": txt_path,
        "content": content,
    }))
}

fn dkim_txt_path_for_private_key(private_key_path: &Path) -> PathBuf {
    private_key_path.with_extension("txt")
}

fn active_line(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        None
    } else {
        Some(line)
    }
}

fn upsert_config_line<F>(
    mut lines: Vec<String>,
    matches_existing: F,
    new_line: String,
) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    let mut replaced = false;
    for line in &mut lines {
        if matches_existing(line) {
            *line = new_line.clone();
            replaced = true;
        }
    }
    if !replaced {
        lines.push(new_line);
    }
    lines
}

fn remove_config_lines<F>(lines: Vec<String>, should_remove: F) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    lines
        .into_iter()
        .filter(|line| !should_remove(line))
        .collect()
}

fn read_lines_if_exists(path: &Path) -> Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?
        .lines()
        .map(ToOwned::to_owned)
        .collect())
}

fn read_file_or_empty(path: &Path) -> Result<String> {
    if !path.exists() {
        return Ok(String::new());
    }
    fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
}

fn write_lines(path: &Path, lines: &[String]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::write(path, join_lines(lines))
        .with_context(|| format!("failed to write {}", path.display()))
}

fn join_lines(lines: &[String]) -> String {
    ensure_trailing_newline(&lines.join("\n"))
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
                CASE
                  WHEN aliases.source = '' THEN '@' || domains.name
                  ELSE aliases.source || '@' || domains.name
                END AS source,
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
                CASE
                  WHEN aliases.source = '' THEN '@' || domains.name
                  ELSE aliases.source || '@' || domains.name
                END AS source,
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
                   CASE
                     WHEN aliases.source = '' THEN '@' || domains.name
                     ELSE aliases.source || '@' || domains.name
                   END AS source,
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
        (Some(hash), false) => normalize_password_hash(&hash).context("invalid --password-hash"),
        (None, true) => {
            let password = read_stdin_secret()?;
            hash_password_with_doveadm(&password)
        }
        (None, false) => {
            let password = read_confirmed_password_from_tty()?;
            hash_password_with_doveadm(&password)
        }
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
    if password.contains(['\r', '\n']) {
        bail!("stdin password must be a single line");
    }
    Ok(password)
}

fn read_confirmed_password_from_tty() -> Result<String> {
    let password = read_secret_from_tty("Password: ")?;
    if password.is_empty() {
        bail!("password must not be empty");
    }
    let confirmation = read_secret_from_tty("Confirm password: ")?;
    if password != confirmation {
        bail!("passwords do not match");
    }
    Ok(password)
}

#[cfg(unix)]
fn read_secret_from_tty(prompt: &str) -> Result<String> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("failed to open /dev/tty; pass --password-stdin or --password-hash")?;
    write!(tty, "{prompt}").context("failed to write password prompt")?;
    tty.flush().context("failed to flush password prompt")?;

    set_tty_echo(&tty, false)?;
    let mut input = String::new();
    let read_result = {
        let mut reader =
            BufReader::new(tty.try_clone().context("failed to clone terminal handle")?);
        reader.read_line(&mut input)
    };
    let restore_result = set_tty_echo(&tty, true);
    writeln!(tty).ok();

    read_result.context("failed to read password from terminal")?;
    restore_result?;

    let password = input.trim_end_matches(['\r', '\n']).to_string();
    if password.contains(['\r', '\n']) {
        bail!("password must be a single line");
    }
    Ok(password)
}

#[cfg(unix)]
fn set_tty_echo(tty: &fs::File, enabled: bool) -> Result<()> {
    let status = ProcessCommand::new("stty")
        .arg(if enabled { "echo" } else { "-echo" })
        .stdin(Stdio::from(
            tty.try_clone().context("failed to clone terminal handle")?,
        ))
        .status()
        .context("failed to run stty")?;
    if !status.success() {
        bail!("stty failed while updating terminal echo");
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_secret_from_tty(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr()
        .flush()
        .context("failed to flush password prompt")?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .context("failed to read password from stdin")?;
    let password = input.trim_end_matches(['\r', '\n']).to_string();
    if password.contains(['\r', '\n']) {
        bail!("password must be a single line");
    }
    Ok(password)
}

fn hash_password_with_doveadm(password: &str) -> Result<String> {
    if !command_exists("doveadm") {
        bail!("doveadm is not on PATH; pass --password-hash instead");
    }
    if password.is_empty() {
        bail!("password must not be empty");
    }
    if password.contains(['\r', '\n']) {
        bail!("password must be a single line");
    }

    let mut child = ProcessCommand::new("doveadm")
        .args(["pw", "-s", "SHA512-CRYPT"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run doveadm pw")?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .context("failed to open doveadm stdin")?;
        writeln!(stdin, "{password}").context("failed to write password to doveadm")?;
        writeln!(stdin, "{password}")
            .context("failed to write password confirmation to doveadm")?;
    }
    let output = child
        .wait_with_output()
        .context("failed to wait for doveadm pw")?;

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
    normalize_password_hash(&hash).context("doveadm returned an unsupported hash")
}

fn normalize_password_hash(hash: &str) -> Result<String> {
    let hash = hash.trim();
    if hash.is_empty() {
        bail!("password hash must not be empty");
    }
    if let Some(rest) = hash.strip_prefix(DOVECOT_SHA512_CRYPT_PREFIX) {
        if rest.starts_with("$6$") {
            return Ok(format!("{DOVECOT_SHA512_CRYPT_PREFIX}{rest}"));
        }
        bail!("SHA512-CRYPT hash must contain $6$ after {DOVECOT_SHA512_CRYPT_PREFIX}");
    }
    if hash.starts_with("$6$") {
        return Ok(format!("{DOVECOT_SHA512_CRYPT_PREFIX}{hash}"));
    }
    bail!("password hash must start with {DOVECOT_SHA512_CRYPT_PREFIX}$6$ or $6$");
}

#[derive(Debug)]
struct DkimMaterial {
    public_key: String,
    dns_txt: String,
}

fn resolve_dkim_material(
    dns_txt: Option<String>,
    public_key: Option<String>,
) -> Result<DkimMaterial> {
    match (dns_txt, public_key) {
        (Some(dns_txt), None) => {
            let dns_txt = normalize_dns_txt_value(&dns_txt)?;
            let public_key = extract_public_key_from_dns_txt(&dns_txt)?;
            Ok(DkimMaterial {
                public_key,
                dns_txt,
            })
        }
        (None, Some(public_key)) => {
            let public_key = normalize_public_key(&public_key)?;
            Ok(DkimMaterial {
                dns_txt: format!("v=DKIM1; k=rsa; p={public_key}"),
                public_key,
            })
        }
        (None, None) => bail!("pass --dns-txt or --public-key"),
        (Some(_), Some(_)) => bail!("pass only one of --dns-txt or --public-key"),
    }
}

fn parse_opendkim_txt(content: &str) -> Result<DkimMaterial> {
    let mut value = String::new();
    let mut in_quote = false;
    let mut escaped = false;

    for ch in content.chars() {
        if escaped {
            if in_quote {
                value.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
            continue;
        }
        if in_quote {
            value.push(ch);
        }
    }

    if value.trim().is_empty() {
        bail!("OpenDKIM TXT file did not contain quoted DNS TXT data");
    }

    let dns_txt = normalize_dns_txt_value(&value)?;
    let public_key = extract_public_key_from_dns_txt(&dns_txt)?;
    Ok(DkimMaterial {
        public_key,
        dns_txt,
    })
}

fn normalize_public_key(public_key: &str) -> Result<String> {
    let public_key = public_key
        .trim()
        .trim_matches('"')
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    if public_key.is_empty() {
        bail!("public key must not be empty");
    }
    if public_key.contains(';') {
        bail!("public key should contain only the base64 p= value, not the full TXT record");
    }
    Ok(public_key)
}

fn normalize_dns_txt_value(dns_txt: &str) -> Result<String> {
    let dns_txt = dns_txt
        .trim()
        .trim_matches('"')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if dns_txt.is_empty() {
        bail!("DNS TXT value must not be empty");
    }
    if !dns_txt.to_ascii_lowercase().contains("v=dkim1") {
        bail!("DNS TXT value must contain v=DKIM1");
    }
    Ok(dns_txt)
}

fn extract_public_key_from_dns_txt(dns_txt: &str) -> Result<String> {
    let value = dns_txt
        .split(';')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("p=").or_else(|| part.strip_prefix("P=")))
        .unwrap_or_default();
    normalize_public_key(value).context("DNS TXT value must contain p=<public-key>")
}

fn normalize_selector(selector: &str) -> Result<String> {
    let selector = selector.trim().to_ascii_lowercase();
    if selector.is_empty() {
        bail!("selector must not be empty");
    }
    if selector.contains('@')
        || selector.contains('/')
        || selector.contains(':')
        || selector.contains(char::is_whitespace)
    {
        bail!("invalid selector: {selector}");
    }
    Ok(selector)
}

fn normalize_trusted_host(host: &str) -> Result<String> {
    let host = host.trim().to_string();
    if host.is_empty() {
        bail!("TrustedHosts entry must not be empty");
    }
    if host.contains(char::is_whitespace) {
        bail!("TrustedHosts entry must not contain whitespace: {host}");
    }
    Ok(host)
}

fn normalize_chown_spec(chown: &str) -> Result<String> {
    let chown = chown.trim().to_string();
    if chown.is_empty() || chown.contains(char::is_whitespace) || !chown.contains(':') {
        bail!("--chown must be in USER:GROUP form");
    }
    Ok(chown)
}

fn dkim_key_name(domain: &str, selector: &str) -> String {
    format!("{selector}._domainkey.{domain}")
}

fn format_dkim_dns_record(key: &DkimKey) -> String {
    format!("{} TXT \"{}\"", key.key_name, key.dns_txt)
}

fn ensure_trailing_newline(content: &str) -> String {
    if content.is_empty() {
        String::new()
    } else if content.ends_with('\n') {
        content.to_string()
    } else {
        format!("{content}\n")
    }
}

#[cfg(unix)]
fn set_private_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = fs::metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)
        .with_context(|| format!("failed to chmod 600 {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_key_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_directory_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = fs::metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?
        .permissions();
    permissions.set_mode(0o750);
    fs::set_permissions(path, permissions)
        .with_context(|| format!("failed to chmod 750 {}", path.display()))
}

#[cfg(not(unix))]
fn set_directory_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn chown_generated_key_files(chown: &str, private_key_path: &Path, txt_path: &Path) -> Result<()> {
    if !command_exists("chown") {
        bail!("chown is not on PATH");
    }
    let output = ProcessCommand::new("chown")
        .arg(chown)
        .arg(private_key_path)
        .arg(txt_path)
        .output()
        .context("failed to run chown")?;
    if !output.status.success() {
        bail!(
            "chown failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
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

fn parse_alias_source(source: &str) -> Result<(String, String)> {
    let source = source.trim();
    if let Some(domain) = source.strip_prefix("*@") {
        return Ok(("".to_string(), normalize_domain(domain)?));
    }
    if let Some(domain) = source.strip_prefix('@') {
        return Ok(("".to_string(), normalize_domain(domain)?));
    }
    parse_email(source)
}

fn normalize_alias_destinations(destinations: Vec<String>) -> Result<Vec<String>> {
    if destinations.is_empty() {
        bail!("at least one destination is required");
    }

    let mut normalized = Vec::with_capacity(destinations.len());
    for destination in destinations {
        let destination = destination.trim().to_string();
        if destination.is_empty() {
            bail!("destination must not be empty");
        }
        if destination.contains(char::is_whitespace) {
            bail!("destination must not contain whitespace: {destination}");
        }
        normalized.push(destination);
    }
    Ok(normalized)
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

fn format_dkim_keys(keys: &[DkimKey]) -> String {
    if keys.is_empty() {
        return "No DKIM keys found.".to_string();
    }
    let mut lines = vec!["id\tdomain\tselector\tprivate_key_path\tactive".to_string()];
    for key in keys {
        lines.push(format!(
            "{}\t{}\t{}\t{}\t{}",
            key.id, key.domain, key.selector, key.private_key_path, key.active
        ));
    }
    lines.join("\n")
}

fn format_trusted_hosts(hosts: &[TrustedHost]) -> String {
    if hosts.is_empty() {
        return "No TrustedHosts entries found.".to_string();
    }
    let mut lines = vec!["id\thost\tactive".to_string()];
    for host in hosts {
        lines.push(format!("{}\t{}\t{}", host.id, host.host, host.active));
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
    fn parse_alias_source_accepts_at_domain_catch_all() {
        let (local, domain) = parse_alias_source("@Example.COM.").unwrap();
        assert_eq!(local, "");
        assert_eq!(domain, "example.com");
    }

    #[test]
    fn parse_alias_source_accepts_star_at_domain_catch_all() {
        let (local, domain) = parse_alias_source("*@Example.COM.").unwrap();
        assert_eq!(local, "");
        assert_eq!(domain, "example.com");
    }

    #[test]
    fn normalize_alias_destinations_accepts_multiple_values() {
        assert_eq!(
            normalize_alias_destinations(vec![
                " info@example.com ".to_string(),
                "admin@example.com".to_string()
            ])
            .unwrap(),
            vec!["info@example.com", "admin@example.com"]
        );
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

    #[test]
    fn parse_opendkim_txt_concatenates_quoted_segments() {
        let txt = r#"mail._domainkey IN TXT ( "v=DKIM1; k=rsa; "
          "p=ABC123" ) ; comment"#;
        let material = parse_opendkim_txt(txt).unwrap();
        assert_eq!(material.public_key, "ABC123");
        assert_eq!(material.dns_txt, "v=DKIM1; k=rsa; p=ABC123");
    }

    #[test]
    fn public_key_material_builds_dns_txt() {
        let material = resolve_dkim_material(None, Some(" ABC123\n".to_string())).unwrap();
        assert_eq!(material.public_key, "ABC123");
        assert_eq!(material.dns_txt, "v=DKIM1; k=rsa; p=ABC123");
    }

    #[test]
    fn password_hash_with_scheme_is_preserved() {
        let hash = "{SHA512-CRYPT}$6$salt$hash";
        assert_eq!(normalize_password_hash(hash).unwrap(), hash);
    }

    #[test]
    fn password_hash_without_scheme_gets_dovecot_prefix() {
        assert_eq!(
            normalize_password_hash("$6$salt$hash").unwrap(),
            "{SHA512-CRYPT}$6$salt$hash"
        );
    }

    #[test]
    fn password_hash_rejects_non_sha512_crypt() {
        assert!(normalize_password_hash("{CRYPT}$1$salt$hash").is_err());
    }

    #[test]
    fn doveadm_hash_includes_sha512_crypt_scheme() {
        if !command_exists("doveadm") {
            eprintln!("skipping doveadm integration test because doveadm is not on PATH");
            return;
        }

        let hash = hash_password_with_doveadm("mailctl-test-password").unwrap();
        assert!(hash.starts_with("{SHA512-CRYPT}$6$"));
    }
}
