//! The identity provider's Postgres store: the schema (`migrations/`), typed
//! repositories and the test database harness. See ARCHITECTURE.md ("Data
//! model").
//!
//! Every repository method is a method of [`Store`], grouped by table in the
//! modules below, and every one takes the [`Issuer`] and filters on it: a
//! row of one issuer is invisible to the other.
//!
//! **Reads** run on the store's pool. **Writes** take the executor to run
//! on, so a caller can combine several writes (a user change, its outbox
//! event and its audit event) in one transaction:
//!
//! ```ignore
//! let mut tx = store.begin().await?;
//! store.set_user_password(&mut *tx, issuer, &user_id, Some(&hash), now).await?;
//! store.append_audit_event(&mut *tx, issuer, &audit).await?;
//! store.append_outbox_event(&mut *tx, issuer, &outbox).await?; // last: see `outbox`
//! tx.commit().await?;
//! ```
//!
//! Outside a transaction, pass `store.pool()`. A write that runs several
//! statements (checking a code, rotating a refresh token, revoking a user's
//! sessions) takes an `impl Acquire` instead (`store.pool()` or `&mut tx`)
//! and runs in its own transaction, or in a savepoint of the caller's.
//! Maintenance (`purge_*`) runs on the pool.
//!
//! Every method that takes `now` uses it for every time it writes or
//! compares, so callers decide the clock (and tests can fix it).
//!
//! Secrets are never stored: callers pass SHA-256 hashes of tokens and codes
//! (and Argon2id hashes of passwords), and the store compares or looks up
//! those.

pub mod audit;
pub mod auth_requests;
pub mod authorization_codes;
pub mod client_assertions;
pub mod client_grants;
pub mod codes;
mod error;
pub mod federation;
pub mod flows;
pub mod instance_settings;
pub mod maintenance;
pub mod outbox;
pub mod passkey_ceremonies;
pub mod recovery_codes;
pub mod refresh_tokens;
pub mod registered_clients;
mod row;
pub mod second_factors;
pub mod sessions;
pub mod signing_keys;
pub mod sso;
#[cfg(feature = "testing")]
pub mod testing;
pub mod totp_credentials;
pub mod users;
pub mod webauthn_credentials;

use std::time::Duration;

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};

pub use error::{Result, StoreError};
/// The connection of a transaction ([`Store::begin`]), for server code that
/// passes one transaction through several repository calls.
pub use sqlx::PgConnection;
pub use weldid_core::Issuer;

/// The embedded migrations (`crates/weldid-store/migrations`).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Handle to the database. Cheap to clone (it wraps the pool).
#[derive(Clone, Debug)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Opens a pool of at most `max_connections` connections to `url`.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Store> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await?;
        Ok(Store { pool })
    }

    pub fn from_pool(pool: PgPool) -> Store {
        Store { pool }
    }

    /// Applies the pending migrations.
    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Starts a transaction for writes that must happen together.
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>> {
        Ok(self.pool.begin().await?)
    }

    /// Runs `select 1`: the database answers (readiness checks).
    pub async fn ping(&self) -> Result<()> {
        sqlx::query("select 1").execute(&self.pool).await?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    //! Rule 13 (cross-tenant access): checks the SQL itself, so a new
    //! query that forgets the issuer fails here before any test has to
    //! think of it.

    use std::collections::BTreeSet;
    use std::path::Path;

    /// The one table without `issuer` (see its migration).
    const INSTALL_WIDE: &[&str] = &["instance_settings"];

    fn files(dir: &str, extension: &str) -> Vec<(String, String)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == extension))
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read_to_string(&path).unwrap())
            })
            .collect();
        out.sort();
        out
    }

    /// `(table, has an issuer column)` for every table the migrations
    /// create.
    fn tables() -> Vec<(String, bool)> {
        let mut tables = Vec::new();
        for (_, sql) in files("migrations", "sql") {
            let sql = sql.to_lowercase();
            let mut rest = sql.as_str();
            while let Some(at) = rest.find("create table ") {
                let after = &rest[at + "create table ".len()..];
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                let body_end = after.find(");").unwrap_or(after.len());
                let has_issuer = after[..body_end]
                    .lines()
                    .any(|line| line.trim_start().starts_with("issuer "));
                tables.push((name, has_issuer));
                rest = &after[body_end..];
            }
        }
        tables
    }

    /// The SQL string literals of a Rust source file: `"…"` (with `\`
    /// line continuations) and `r#"…"#`.
    fn sql_literals(source: &str) -> Vec<String> {
        let mut out = Vec::new();
        let bytes = source.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i..].starts_with(b"r#\"") {
                let end = source[i + 3..].find("\"#").unwrap() + i + 3;
                out.push(source[i + 3..end].to_owned());
                i = end + 2;
            } else if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\'') {
                let mut text = String::new();
                let mut j = i + 1;
                while bytes[j] != b'"' {
                    if bytes[j] == b'\\' {
                        j += 1;
                        if bytes[j] == b'\n' || bytes[j] == b'\r' {
                            // `\` at the end of a line: skip the newline
                            // and the next line's indentation.
                            while bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            text.push(' ');
                            continue;
                        }
                    }
                    let c = source[j..].chars().next().unwrap();
                    text.push(c);
                    j += c.len_utf8();
                }
                out.push(text);
                i = j + 1;
            } else {
                i += 1;
            }
        }
        out.into_iter()
            .filter(|text| {
                let first = text.trim_start().to_lowercase();
                ["select ", "insert ", "update ", "delete ", "with "]
                    .iter()
                    .any(|keyword| first.starts_with(keyword))
            })
            .collect()
    }

    fn tokens(sql: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut word = String::new();
        for c in sql.to_lowercase().chars() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$' {
                word.push(c);
            } else {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                if !c.is_whitespace() {
                    out.push(c.to_string());
                }
            }
        }
        if !word.is_empty() {
            out.push(word);
        }
        out
    }

    fn is_issuer(token: &str) -> bool {
        token == "issuer" || token.ends_with(".issuer")
    }

    fn is_param(token: &str) -> bool {
        token.starts_with('$')
    }

    /// Why `sql` doesn't filter every table it touches on the issuer, if
    /// it doesn't: each reference to a table with an `issuer` column needs
    /// an `issuer = $n` (or an insert that writes `issuer`), or an
    /// `a.issuer = b.issuer` tying it to one that has; and at least one of
    /// them must be a parameter.
    fn issuer_problem(sql: &str, issuer_tables: &BTreeSet<String>) -> Option<String> {
        let tokens = tokens(sql);
        let mut references = 0;
        let mut bound = 0;
        let mut joined = 0;
        for (i, token) in tokens.iter().enumerate() {
            let next = tokens.get(i + 1).map_or("", String::as_str);
            if matches!(token.as_str(), "from" | "join" | "into" | "update")
                && issuer_tables.contains(next)
            {
                references += 1;
                // `insert into t (…, issuer, …)`.
                if token == "into" && tokens.get(i + 2).is_some_and(|t| t == "(") {
                    let columns = tokens[i + 3..].iter().take_while(|t| *t != ")");
                    if columns.clone().any(|t| t == "issuer") {
                        bound += 1;
                    }
                }
            }
            if token == "=" && i > 0 {
                let left = tokens[i - 1].as_str();
                if (is_issuer(left) && is_param(next)) || (is_param(left) && is_issuer(next)) {
                    bound += 1;
                } else if is_issuer(left) && is_issuer(next) {
                    joined += 1;
                }
            }
        }
        if references == 0 {
            return None;
        }
        if bound == 0 {
            return Some("no issuer parameter".to_owned());
        }
        (bound + joined < references).then(|| {
            format!("{references} tables, {bound} issuer parameters, {joined} issuer joins")
        })
    }

    #[test]
    fn every_query_filters_on_issuer() {
        let tables = tables();
        assert!(tables.len() >= 20, "{tables:?}");
        for (table, has_issuer) in &tables {
            assert_eq!(
                *has_issuer,
                !INSTALL_WIDE.contains(&table.as_str()),
                "{table}: every table carries `issuer`"
            );
        }
        let issuer_tables: BTreeSet<String> = tables
            .into_iter()
            .filter(|(_, has_issuer)| *has_issuer)
            .map(|(table, _)| table)
            .collect();

        let mut checked = 0;
        let mut problems = Vec::new();
        for (file, source) in files("src", "rs") {
            // The test harness creates and drops whole databases.
            if file == "testing.rs" {
                continue;
            }
            // Only the code, not this test's own examples.
            let code = source.split("#[cfg(test)]").next().unwrap();
            for sql in sql_literals(code) {
                checked += 1;
                if let Some(problem) = issuer_problem(&sql, &issuer_tables) {
                    problems.push(format!("{file}: {problem}: {}", sql.trim()));
                }
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
        assert!(checked > 120, "found only {checked} statements");
    }

    #[test]
    fn the_issuer_check_catches_what_it_should() {
        let tables: BTreeSet<String> = ["users", "sessions"].map(str::to_owned).into();
        for good in [
            "select id from users where issuer = $1 and id = $2",
            "update users set name = $3 where id = $2 and issuer = $1",
            "delete from users where $1 = issuer",
            "insert into users (id, issuer, email) values ($1, $2, $3)",
            "select s.id from sessions s join users u on u.id = s.user_id and u.issuer = s.issuer \
             where s.issuer = $1",
            "select key from instance_settings where key = $1",
        ] {
            assert_eq!(issuer_problem(good, &tables), None, "{good}");
        }
        for bad in [
            "select id, issuer from users where id = $1",
            "update users set issuer = issuer where id = $1",
            "delete from users where id = $1",
            "insert into users (id, email) values ($1, $2)",
            "select s.id from sessions s join users u on u.id = s.user_id where s.issuer = $1",
            "select s.id from sessions s join users u on u.issuer = s.issuer",
        ] {
            assert!(issuer_problem(bad, &tables).is_some(), "{bad}");
        }
    }
}
