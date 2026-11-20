//! `weldid`: the WeldID server and its operator commands. See ARCHITECTURE.md
//! ("Crates", "Configuration").
//!
//! ```text
//! weldid serve --config weldid.toml
//! weldid migrate --config weldid.toml
//! weldid check-config --config weldid.toml
//! weldid keys rotate --config weldid.toml [--issuer platform|staff]
//! weldid admin user create --config weldid.toml --email ada@example.com --name "Ada Lovelace"
//! weldid admin user disable|enable|revoke-sessions --config weldid.toml (--email … | --id usr_…)
//! weldid admin user import --config weldid.toml [--dry-run] < accounts.jsonl
//! weldid admin staff add --config weldid.toml --email … --name … [--roles a,b]
//! ```
//!
//! `--config` can also come from `WELDID_CONFIG`; secrets always come from
//! the environment (`WELDID_DATABASE_URL`, `WELDID_MASTER_KEY`, …). Logs go to
//! stderr, as JSON unless `--log-format text`; `RUST_LOG` filters them
//! (default `info`). Command output goes to stdout.

use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;
use weldid_core::Issuer;
use weldid_core::clock::{Clock, SystemClock};
use weldid_core::config::Config;
use weldid_core::crypto::Sealer;
use weldid_server::admin::cli::{
    self, CliError, ImportOutcome, ImportedAccount, NewAccount, UserRef,
};
use weldid_server::keys::KeyManager;
use weldid_store::Store;

/// Exit codes.
pub mod exit {
    /// Done.
    pub const OK: u8 = 0;
    /// The configuration or its secrets are invalid (or unreadable).
    pub const CONFIG: u8 = 1;
    /// Bad arguments (clap's own exit code), or an invalid value.
    pub const USAGE: u8 = 2;
    /// The command failed while running: database, listeners, keys.
    pub const FAILURE: u8 = 3;
    /// No user matched `--email` / `--id`.
    pub const NOT_FOUND: u8 = 4;
    /// A user with that email address (or, on import, that id) exists; or
    /// an import refused at least one account.
    pub const CONFLICT: u8 = 5;
}

const EXIT_CODES: &str = "Exit codes: 0 done; 1 invalid configuration; 2 bad arguments; \
3 failed while running (database, listeners, keys); 4 no such user; 5 email address taken.";

/// Database connections the one-shot commands use.
const COMMAND_POOL_SIZE: u32 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "weldid",
    version,
    about = "WeldID: the OpenID Connect provider of a WeldSuite install",
    after_help = EXIT_CODES
)]
pub struct Cli {
    /// Log format: json (default; for log collectors) or text (for people).
    #[arg(long, value_enum, default_value_t = LogFormat::Json, global = true)]
    pub log_format: LogFormat,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IssuerArg {
    Platform,
    Staff,
}

impl From<IssuerArg> for Issuer {
    fn from(issuer: IssuerArg) -> Issuer {
        match issuer {
            IssuerArg::Platform => Issuer::Platform,
            IssuerArg::Staff => Issuer::Staff,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct ConfigArg {
    /// Path of weldid.toml.
    #[arg(long, env = "WELDID_CONFIG", value_name = "PATH")]
    pub config: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server (public and ops listeners, background jobs).
    Serve(ConfigArg),
    /// Apply the pending database migrations.
    Migrate(ConfigArg),
    /// Check weldid.toml and the secrets; print every problem (exit 1 if
    /// any).
    CheckConfig(ConfigArg),
    /// Signing keys.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Users and staff.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Rotate now: current keys stop signing (and stay published a day),
    /// new keys sign from now.
    Rotate {
        #[command(flatten)]
        config: ConfigArg,
        /// Only this issuer (default: both).
        #[arg(long, value_enum)]
        issuer: Option<IssuerArg>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Users of an issuer (default: platform).
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Staff (users of the staff issuer).
    Staff {
        #[command(subcommand)]
        command: StaffCommand,
    },
}

#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
pub struct Who {
    /// The user's email address.
    #[arg(long)]
    pub email: Option<String>,
    /// The user's id (usr_…).
    #[arg(long)]
    pub id: Option<String>,
}

impl Who {
    fn user_ref(&self) -> UserRef {
        match (&self.email, &self.id) {
            (Some(email), _) => UserRef::Email(email.clone()),
            (None, Some(id)) => UserRef::Id(id.clone()),
            // clap requires one of the two.
            (None, None) => UserRef::Id(String::new()),
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct UserTarget {
    #[command(flatten)]
    pub config: ConfigArg,
    #[command(flatten)]
    pub who: Who,
    #[arg(long, value_enum, default_value_t = IssuerArg::Platform)]
    pub issuer: IssuerArg,
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Create a user without a password (they set one with "forgot
    /// password"). Prints the new user's id.
    Create {
        #[command(flatten)]
        config: ConfigArg,
        #[arg(long)]
        email: String,
        /// Full name ("Ada Lovelace").
        #[arg(long)]
        name: String,
        #[arg(long, value_enum, default_value_t = IssuerArg::Platform)]
        issuer: IssuerArg,
    },
    /// Disable a user and revoke their sessions and refresh tokens.
    Disable(UserTarget),
    /// Enable a disabled user.
    Enable(UserTarget),
    /// Revoke every session and refresh token of a user.
    RevokeSessions(UserTarget),
    /// Import accounts from an earlier provider, one JSON object per line
    /// on stdin: {"id", "email", "name"?, "givenName"?, "familyName"?,
    /// "locale"?, "picture"?, "emailVerified"?, "passwordHash"?,
    /// "totpSecret"?, "links"?: [{"provider", "subject", "tenant"?,
    /// "email"?}], "disabled"?}. Each keeps its id (Zitadel's digits or
    /// Clerk's user_…), so the subject the applications know stays the
    /// same. A bcrypt passwordHash, a totpSecret and links need
    /// emailVerified. Without a password, people sign in with an email code
    /// or set one with "forgot password". Prints one line per account (its
    /// id, never its email or a secret) and a count; running it again skips
    /// what is there. Exit 5 if any account was refused.
    Import {
        #[command(flatten)]
        config: ConfigArg,
        #[arg(long, value_enum, default_value_t = IssuerArg::Platform)]
        issuer: IssuerArg,
        /// Check every account and print what would happen; write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum StaffCommand {
    /// Add a staff member without a password: they set one at
    /// /staff/forgot. Prints the new user's id.
    Add {
        #[command(flatten)]
        config: ConfigArg,
        #[arg(long)]
        email: String,
        /// Full name ("Ada Lovelace").
        #[arg(long)]
        name: String,
        /// Roles, comma-separated (stored as metadata.roles).
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
    },
}

fn out(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn err(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    let _ = match format {
        LogFormat::Json => builder.json().try_init(),
        LogFormat::Text => builder.try_init(),
    };
}

/// Reads and validates the configuration, printing its problems.
fn load_config(path: &Path) -> Result<Config, u8> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        err(&format!("error: {}: {error}", path.display()));
        exit::CONFIG
    })?;
    Config::from_toml_str_with_process_env(&text).map_err(|error| {
        err(&format!("error: {error}"));
        err("run `weldid check-config` for every problem");
        exit::CONFIG
    })
}

async fn connect(config: &Config) -> Result<Store, u8> {
    Store::connect(config.secrets.database_url.expose(), COMMAND_POOL_SIZE)
        .await
        .map_err(|error| {
            err(&format!("error: {error}"));
            exit::FAILURE
        })
}

fn cli_failure(error: &CliError) -> u8 {
    err(&format!("error: {error}"));
    match error {
        CliError::NotFound => exit::NOT_FOUND,
        CliError::EmailTaken | CliError::IdTaken | CliError::LinkTaken => exit::CONFLICT,
        CliError::Invalid(_) => exit::USAGE,
        CliError::Store(_) => exit::FAILURE,
    }
}

fn check_config(path: &Path) -> u8 {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            err(&format!("error: {}: {error}", path.display()));
            return exit::CONFIG;
        }
    };
    match cli::config_problems(&text, &|name| std::env::var(name).ok()) {
        Ok(_) => {
            out(&format!("{}: configuration OK", path.display()));
            exit::OK
        }
        Err(problems) => {
            err(&format!(
                "{}: {} problem{}:",
                path.display(),
                problems.len(),
                if problems.len() == 1 { "" } else { "s" }
            ));
            for problem in problems {
                err(&format!("  - {problem}"));
            }
            exit::CONFIG
        }
    }
}

async fn run(command: Command) -> Result<(), u8> {
    let now = || SystemClock.now();
    match command {
        Command::CheckConfig(args) => match check_config(&args.config) {
            exit::OK => Ok(()),
            code => Err(code),
        },
        Command::Serve(args) => {
            let config = load_config(&args.config)?;
            weldid_server::serve(config).await.map_err(|error| {
                tracing::error!(error = %error, "WeldID stopped");
                err(&format!("error: {error}"));
                exit::FAILURE
            })
        }
        Command::Migrate(args) => {
            let config = load_config(&args.config)?;
            let store = connect(&config).await?;
            store.migrate().await.map_err(|error| {
                err(&format!("error: {error}"));
                exit::FAILURE
            })?;
            out("migrations applied");
            Ok(())
        }
        Command::Keys {
            command: KeysCommand::Rotate { config, issuer },
        } => {
            let config = load_config(&config.config)?;
            let store = connect(&config).await?;
            let sealer = Sealer::new(&config.secrets.master_key).map_err(|error| {
                err(&format!("error: {error}"));
                exit::CONFIG
            })?;
            let keys = KeyManager::new(store, sealer);
            let issuers: Vec<Issuer> = match issuer {
                Some(issuer) => vec![issuer.into()],
                None => Issuer::ALL.to_vec(),
            };
            for issuer in issuers {
                keys.rotate(issuer, now()).await.map_err(|error| {
                    err(&format!("error: {issuer}: {error}"));
                    exit::FAILURE
                })?;
                out(&format!("{issuer}: signing keys rotated"));
            }
            Ok(())
        }
        Command::Admin { command } => admin(command, now()).await,
    }
}

async fn admin(command: AdminCommand, now: time::OffsetDateTime) -> Result<(), u8> {
    match command {
        AdminCommand::User {
            command:
                UserCommand::Create {
                    config,
                    email,
                    name,
                    issuer,
                },
        } => {
            let config = load_config(&config.config)?;
            let store = connect(&config).await?;
            let account = NewAccount {
                email,
                name,
                roles: Vec::new(),
            };
            let user = cli::create_user(&store, issuer.into(), &config.public_url, &account, now)
                .await
                .map_err(|error| cli_failure(&error))?;
            out(user.id.as_str());
            Ok(())
        }
        AdminCommand::User {
            command:
                UserCommand::Import {
                    config,
                    issuer,
                    dry_run,
                },
        } => {
            let config = load_config(&config.config)?;
            let store = connect(&config).await?;
            let sealer = Sealer::new(&config.secrets.master_key).map_err(|error| {
                err(&format!("error: {error}"));
                exit::CONFIG
            })?;
            let origins = cli::WellKnownOrigins::default();
            let target = cli::ImportTarget {
                store: &store,
                issuer: issuer.into(),
                public_url: &config.public_url,
                sealer: &sealer,
                origins: &origins,
            };
            import(&target, dry_run, now).await
        }
        AdminCommand::User {
            command: UserCommand::Disable(target),
        } => set_active(&target, false, now).await,
        AdminCommand::User {
            command: UserCommand::Enable(target),
        } => set_active(&target, true, now).await,
        AdminCommand::User {
            command: UserCommand::RevokeSessions(target),
        } => {
            let config = load_config(&target.config.config)?;
            let store = connect(&config).await?;
            let revoked =
                cli::revoke_sessions(&store, target.issuer.into(), &target.who.user_ref(), now)
                    .await
                    .map_err(|error| cli_failure(&error))?;
            out(&format!("{} session(s) revoked", revoked.len()));
            Ok(())
        }
        AdminCommand::Staff {
            command:
                StaffCommand::Add {
                    config,
                    email,
                    name,
                    roles,
                },
        } => {
            let config = load_config(&config.config)?;
            let store = connect(&config).await?;
            let account = NewAccount {
                email,
                name,
                roles: roles
                    .into_iter()
                    .map(|role| role.trim().to_owned())
                    .filter(|role| !role.is_empty())
                    .collect(),
            };
            let user = cli::create_user(&store, Issuer::Staff, &config.public_url, &account, now)
                .await
                .map_err(|error| cli_failure(&error))?;
            out(user.id.as_str());
            Ok(())
        }
    }
}

/// `admin user import`: every line of stdin, each on its own (one refused
/// account doesn't stop the rest). A database failure stops the run; what
/// it imported stays, and running it again goes on from there.
async fn import(
    target: &cli::ImportTarget<'_>,
    dry_run: bool,
    now: time::OffsetDateTime,
) -> Result<(), u8> {
    let (mut imported, mut there, mut refused) = (0_u32, 0_u32, 0_u32);
    for (index, line) in std::io::stdin().lock().lines().enumerate() {
        let number = index + 1;
        let line = line.map_err(|error| {
            err(&format!("error: reading line {number}: {error}"));
            exit::FAILURE
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let account: ImportedAccount = match serde_json::from_str(&line) {
            Ok(account) => account,
            Err(error) => {
                // A missing or unknown field is named; any other message
                // could quote a value (an email address), so only its kind.
                let message = error.to_string();
                let why = if message.starts_with("missing field")
                    || message.starts_with("unknown field")
                {
                    message
                } else {
                    format!("{:?} error at column {}", error.classify(), error.column())
                };
                out(&format!("refused line {number}: not an account: {why}"));
                refused += 1;
                continue;
            }
        };
        let id = account.id.trim().to_owned();
        match cli::import_user(target, &account, dry_run, now).await {
            Ok(ImportOutcome::Imported) => {
                out(&format!(
                    "{} {id}",
                    if dry_run { "would import" } else { "imported" }
                ));
                imported += 1;
            }
            Ok(ImportOutcome::AlreadyThere) => {
                out(&format!("already there {id}"));
                there += 1;
            }
            Err(CliError::Store(error)) => {
                err(&format!("error: line {number} ({id}): {error}"));
                return Err(exit::FAILURE);
            }
            Err(error) => {
                out(&format!("refused line {number} ({id}): {error}"));
                refused += 1;
            }
        }
    }
    out(&format!(
        "{imported} {}, {there} already there, {refused} refused",
        if dry_run { "to import" } else { "imported" }
    ));
    if refused > 0 {
        Err(exit::CONFLICT)
    } else {
        Ok(())
    }
}

async fn set_active(
    target: &UserTarget,
    active: bool,
    now: time::OffsetDateTime,
) -> Result<(), u8> {
    let config = load_config(&target.config.config)?;
    let store = connect(&config).await?;
    let user = cli::set_active(
        &store,
        target.issuer.into(),
        &config.public_url,
        &target.who.user_ref(),
        active,
        now,
    )
    .await
    .map_err(|error| cli_failure(&error))?;
    out(&format!(
        "{}: {}",
        user.id,
        if active { "enabled" } else { "disabled" }
    ));
    Ok(())
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(exit::USAGE));
        }
    };
    init_logging(cli.log_format);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            err(&format!("error: tokio runtime: {error}"));
            return ExitCode::from(exit::FAILURE);
        }
    };
    match runtime.block_on(run(cli.command)) {
        Ok(()) => ExitCode::from(exit::OK),
        Err(code) => ExitCode::from(code),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use clap::CommandFactory as _;
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("weldid").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn serve_and_friends_take_a_config() {
        let cli = parse(&["serve", "--config", "/etc/weldid/weldid.toml"]).unwrap();
        assert_eq!(cli.log_format, LogFormat::Json);
        let Command::Serve(args) = cli.command else {
            panic!("not serve");
        };
        assert_eq!(args.config, PathBuf::from("/etc/weldid/weldid.toml"));
        let cli = parse(&["--log-format", "text", "check-config", "--config", "w.toml"]).unwrap();
        assert_eq!(cli.log_format, LogFormat::Text);
        assert!(matches!(cli.command, Command::CheckConfig(_)));
        assert!(matches!(
            parse(&["migrate", "--config", "w.toml", "--log-format", "text"])
                .unwrap()
                .command,
            Command::Migrate(_)
        ));
        let error = parse(&["serve", "--log-format", "yaml", "--config", "w.toml"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidValue);
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn keys_rotate_takes_an_optional_issuer() {
        let cli = parse(&["keys", "rotate", "--config", "w.toml"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Keys {
                command: KeysCommand::Rotate { issuer: None, .. }
            }
        ));
        let cli = parse(&["keys", "rotate", "--config", "w.toml", "--issuer", "staff"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Keys {
                command: KeysCommand::Rotate {
                    issuer: Some(IssuerArg::Staff),
                    ..
                }
            }
        ));
        assert!(parse(&["keys", "rotate", "--config", "w.toml", "--issuer", "other"]).is_err());
    }

    #[test]
    fn admin_commands() {
        let cli = parse(&[
            "admin",
            "staff",
            "add",
            "--config",
            "w.toml",
            "--email",
            "eve@example.com",
            "--name",
            "Eve Example",
            "--roles",
            "support,billing",
        ])
        .unwrap();
        let Command::Admin {
            command:
                AdminCommand::Staff {
                    command:
                        StaffCommand::Add {
                            email, name, roles, ..
                        },
                },
        } = cli.command
        else {
            panic!("not staff add");
        };
        assert_eq!(email, "eve@example.com");
        assert_eq!(name, "Eve Example");
        assert_eq!(roles, vec!["support".to_owned(), "billing".to_owned()]);

        let cli = parse(&[
            "admin",
            "user",
            "disable",
            "--config",
            "w.toml",
            "--email",
            "ada@example.com",
        ])
        .unwrap();
        let Command::Admin {
            command:
                AdminCommand::User {
                    command: UserCommand::Disable(target),
                },
        } = cli.command
        else {
            panic!("not user disable");
        };
        assert_eq!(target.issuer, IssuerArg::Platform);
        assert_eq!(
            target.who.user_ref(),
            UserRef::Email("ada@example.com".to_owned())
        );

        // Exactly one of --email and --id.
        assert!(parse(&["admin", "user", "enable", "--config", "w.toml"]).is_err());
        let both = parse(&[
            "admin",
            "user",
            "revoke-sessions",
            "--config",
            "w.toml",
            "--email",
            "a@b.co",
            "--id",
            "usr_x",
        ])
        .unwrap_err();
        assert_eq!(both.kind(), ErrorKind::ArgumentConflict);
        let cli = parse(&[
            "admin",
            "user",
            "revoke-sessions",
            "--config",
            "w.toml",
            "--id",
            "usr_x",
            "--issuer",
            "staff",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Admin {
                command: AdminCommand::User {
                    command: UserCommand::RevokeSessions(UserTarget {
                        issuer: IssuerArg::Staff,
                        ..
                    })
                }
            }
        ));
        // A name is required to create a user.
        assert!(
            parse(&[
                "admin", "user", "create", "--config", "w.toml", "--email", "a@b.co"
            ])
            .is_err()
        );
    }

    #[test]
    fn admin_user_import_takes_a_dry_run() {
        let cli = parse(&["admin", "user", "import", "--config", "w.toml", "--dry-run"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Admin {
                command: AdminCommand::User {
                    command: UserCommand::Import {
                        issuer: IssuerArg::Platform,
                        dry_run: true,
                        ..
                    }
                }
            }
        ));
        let cli = parse(&["admin", "user", "import", "--config", "w.toml"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Admin {
                command: AdminCommand::User {
                    command: UserCommand::Import { dry_run: false, .. }
                }
            }
        ));
    }

    #[test]
    fn help_lists_the_exit_codes() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("Exit codes"), "{help}");
        for command in ["serve", "migrate", "check-config", "keys", "admin"] {
            assert!(help.contains(command), "{command}");
        }
    }
}
