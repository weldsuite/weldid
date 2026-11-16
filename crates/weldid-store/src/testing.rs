//! Test database harness (cargo feature `testing`).
//!
//! [`TestDb::new`] gives each test a fresh, migrated database:
//!
//! - With `WELDID_TEST_DATABASE_URL` set (CI), it connects there and creates
//!   one `weldid_t_<time>_<random>` database per test. The URL's user needs
//!   `CREATEDB`. Leftovers older than a day (a killed run) are dropped on the
//!   next run.
//! - Otherwise it starts one embedded Postgres per test process
//!   (`postgresql_embedded`, binaries downloaded once from
//!   theseus-rs/postgresql-binaries) and creates the databases there. The
//!   binaries (about 130 MB) and the data directories live under
//!   `WELDID_PG_EMBEDDED_DIR`, else `<temp>/weldid-pg-embedded`. The cluster
//!   stops when the test process
//!   exits: a small watchdog process waits for the end of its stdin (closed
//!   by the OS when the test process ends) and stops the server; a run whose
//!   watchdog was killed too is cleaned up by the next run.
//!
//! Each database is dropped when its [`TestDb`] is dropped.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use postgresql_embedded::{
    BOOTSTRAP_DATABASE, BOOTSTRAP_SUPERUSER, PostgreSQL, Settings, VersionReq,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, Row};
use tokio::sync::OnceCell;

use crate::Store;

/// Points the harness at an existing server instead of the embedded one.
pub const DATABASE_URL_ENV: &str = "WELDID_TEST_DATABASE_URL";
/// Where the embedded server's binaries and data directories go.
pub const EMBEDDED_DIR_ENV: &str = "WELDID_PG_EMBEDDED_DIR";

/// The Postgres the embedded server runs: the major version production runs.
const EMBEDDED_VERSION: &str = "=17.12.0";
const RELEASES_URL: &str = "https://github.com/theseus-rs/postgresql-binaries";
const DATABASE_PREFIX: &str = "weldid_t_";
/// Test databases on a shared server older than this are a killed run's.
const STALE_DATABASE_SECS: u64 = 24 * 60 * 60;
/// Connections per test database. Tests that race statements need several.
const POOL_SIZE: u32 = 8;

type HarnessError = Box<dyn std::error::Error + Send + Sync>;

/// A fresh, migrated database for one test.
pub struct TestDb {
    pub store: Store,
    name: String,
    admin: PgConnectOptions,
}

impl TestDb {
    /// Creates and migrates a new database.
    ///
    /// # Panics
    /// When no server can be reached or started; a test can't run without
    /// one.
    pub async fn new() -> TestDb {
        match Self::create().await {
            Ok(db) => db,
            Err(error) => panic!("weldid-store test database: {error}"),
        }
    }

    async fn create() -> Result<TestDb, HarnessError> {
        let server = SERVER.get_or_try_init(Server::start).await?;
        let name = format!(
            "{DATABASE_PREFIX}{}_{}",
            unix_now(),
            hex(&weldid_core::crypto::random_bytes::<6>())
        );
        let mut admin = server.admin.connect().await?;
        // Identifiers can't be bound; the name is ours (prefix, digits, hex).
        sqlx::query(AssertSqlSafe(format!("create database \"{name}\"")))
            .execute(&mut admin)
            .await?;
        admin.close().await?;

        let pool = PgPoolOptions::new()
            .max_connections(POOL_SIZE)
            .connect_with(server.admin.clone().database(&name))
            .await?;
        let store = Store::from_pool(pool);
        store.migrate().await?;
        Ok(TestDb {
            store,
            name,
            admin: server.admin.clone(),
        })
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        // Async work can't run in `drop`, and the test's runtime may be
        // shutting down: drop the database from a thread with its own
        // runtime. `with (force)` ends the pool's open connections.
        let admin = self.admin.clone();
        let name = std::mem::take(&mut self.name);
        let worker = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                if let Ok(mut conn) = admin.connect().await {
                    let sql = format!("drop database if exists \"{name}\" with (force)");
                    let _ = sqlx::query(AssertSqlSafe(sql)).execute(&mut conn).await;
                    let _ = conn.close().await;
                }
            });
        });
        let _ = worker.join();
    }
}

static SERVER: OnceCell<Server> = OnceCell::const_new();

/// The server the test databases are created on, for the whole process.
struct Server {
    /// Connects to the maintenance database.
    admin: PgConnectOptions,
    _embedded: Option<Embedded>,
}

impl Server {
    async fn start() -> Result<Server, HarnessError> {
        if let Ok(url) = std::env::var(DATABASE_URL_ENV) {
            let admin = PgConnectOptions::from_str(&url)?;
            drop_stale_databases(&admin).await?;
            return Ok(Server {
                admin,
                _embedded: None,
            });
        }
        let embedded = Embedded::start().await?;
        let settings = embedded.postgres.settings();
        let admin = PgConnectOptions::new()
            .host(&settings.host)
            .port(settings.port)
            .username(&settings.username)
            .password(&settings.password)
            .database(BOOTSTRAP_DATABASE)
            .ssl_mode(PgSslMode::Disable);
        Ok(Server {
            admin,
            _embedded: Some(embedded),
        })
    }
}

/// Drops test databases a killed run left on a shared server.
async fn drop_stale_databases(admin: &PgConnectOptions) -> Result<(), HarnessError> {
    let mut conn = admin.connect().await?;
    let names: Vec<String> =
        sqlx::query("select datname from pg_database where starts_with(datname, $1)")
            .bind(DATABASE_PREFIX)
            .fetch_all(&mut conn)
            .await?
            .iter()
            .map(|row| row.try_get::<String, _>(0))
            .collect::<Result<_, _>>()?;
    let now = unix_now();
    for name in names {
        let created = name
            .strip_prefix(DATABASE_PREFIX)
            .and_then(|rest| rest.split('_').next())
            .and_then(|secs| secs.parse::<u64>().ok());
        let is_ours = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if is_ours && created.is_some_and(|secs| now.saturating_sub(secs) > STALE_DATABASE_SECS) {
            let sql = format!("drop database if exists \"{name}\" with (force)");
            sqlx::query(AssertSqlSafe(sql)).execute(&mut conn).await?;
        }
    }
    conn.close().await?;
    Ok(())
}

/// The embedded server of this process. Never dropped (it lives in a
/// static); the watchdog stops it when the process ends.
struct Embedded {
    postgres: PostgreSQL,
    _watchdog: Option<Child>,
    /// Held for the life of the process: a run directory whose lock can be
    /// taken belongs to a process that is gone.
    _run_lock: File,
}

impl Embedded {
    async fn start() -> Result<Embedded, HarnessError> {
        let root = embedded_root();
        let runs = root.join("runs");
        fs::create_dir_all(&runs)?;

        let mut settings = Settings {
            releases_url: RELEASES_URL.to_owned(),
            version: VersionReq::parse(EMBEDDED_VERSION)?,
            installation_dir: root.join("install"),
            password_file: PathBuf::new(),
            data_dir: PathBuf::new(),
            host: "127.0.0.1".to_owned(),
            port: 0,
            username: BOOTSTRAP_SUPERUSER.to_owned(),
            password: hex(&weldid_core::crypto::random_bytes::<16>()),
            temporary: false,
            // initdb on a cold Windows machine takes longer than the default 5 s.
            timeout: Some(Duration::from_secs(300)),
            configuration: [
                ("fsync", "off"),
                ("synchronous_commit", "off"),
                ("full_page_writes", "off"),
                ("max_connections", "300"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
            trust_installation_dir: false,
            socket_dir: None,
        };

        // One process at a time sweeps, creates its run directory and
        // installs or initialises, so none sees another's half-made run and
        // two never extract the binaries over each other.
        let setup_lock = File::create(root.join("setup.lock"))?;
        setup_lock.lock()?;

        let run = runs.join(format!(
            "{}-{}",
            std::process::id(),
            hex(&weldid_core::crypto::random_bytes::<4>())
        ));
        fs::create_dir_all(&run)?;
        let run_lock = File::create(run.join("run.lock"))?;
        run_lock.lock()?;
        settings.password_file = run.join("pgpass");
        settings.data_dir = run.join("data");

        let mut postgres = PostgreSQL::new(settings);
        let pg_ctl = pg_ctl_path(&postgres.settings().binary_dir());
        sweep_stale_runs(&runs, &run, &pg_ctl);
        let setup = postgres.setup().await;
        drop(setup_lock);
        setup?;

        let pg_ctl = pg_ctl_path(&postgres.settings().binary_dir());
        let watchdog = spawn_watchdog(&pg_ctl, &run).ok();
        postgres.start().await?;
        Ok(Embedded {
            postgres,
            _watchdog: watchdog,
            _run_lock: run_lock,
        })
    }
}

fn embedded_root() -> PathBuf {
    match std::env::var_os(EMBEDDED_DIR_ENV) {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => std::env::temp_dir().join("weldid-pg-embedded"),
    }
}

fn pg_ctl_path(binary_dir: &Path) -> PathBuf {
    binary_dir.join(if cfg!(windows) {
        "pg_ctl.exe"
    } else {
        "pg_ctl"
    })
}

/// Removes the run directories of test processes that are gone, stopping a
/// server one of them left running.
fn sweep_stale_runs(runs: &Path, own: &Path, pg_ctl: &Path) {
    let Ok(entries) = fs::read_dir(runs) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if dir == own || !dir.is_dir() {
            continue;
        }
        let lock = File::options()
            .read(true)
            .write(true)
            .open(dir.join("run.lock"));
        let stale = match &lock {
            Ok(file) => file.try_lock().is_ok(),
            // Every run creates its lock under the setup lock, so a run
            // without one is a removal that was cut short.
            Err(_) => true,
        };
        if !stale {
            continue;
        }
        let data = dir.join("data");
        if data.join("postmaster.pid").exists() && pg_ctl.exists() {
            let _ = Command::new(pg_ctl)
                .args(["stop", "-m", "immediate", "-w", "-D"])
                .arg(&data)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        drop(lock);
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Starts the process that stops the server and removes the run directory
/// once this process is gone. It blocks reading its stdin; the OS closes the
/// other end when this process exits, however it exits.
fn spawn_watchdog(pg_ctl: &Path, run: &Path) -> std::io::Result<Child> {
    let mut command = if cfg!(windows) {
        let mut command = Command::new("powershell.exe");
        command.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$null = [Console]::In.ReadToEnd(); \
             & $env:WELDID_PG_CTL stop -m immediate -w -D $env:WELDID_PG_DATA *> $null; \
             Start-Sleep -Milliseconds 500; \
             Remove-Item -LiteralPath $env:WELDID_PG_RUN -Recurse -Force -ErrorAction SilentlyContinue",
        ]);
        command
    } else {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "cat >/dev/null; \"$WELDID_PG_CTL\" stop -m immediate -w -D \"$WELDID_PG_DATA\" >/dev/null 2>&1; \
             rm -rf \"$WELDID_PG_RUN\"",
        ]);
        command
    };
    command
        .env("WELDID_PG_CTL", pg_ctl)
        .env("WELDID_PG_DATA", run.join("data"))
        .env("WELDID_PG_RUN", run)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}
