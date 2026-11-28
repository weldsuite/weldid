# WeldID

WeldID is the OpenID Connect provider of WeldSuite's Kubernetes editions: the
EU edition and self-hosted installs. It signs people in and issues tokens.
WeldSuite's Global edition uses Clerk and does not run WeldID.

WeldID is written in Rust and licensed under AGPL-3.0-only.

## What WeldID is

- An OpenID Connect provider for **one install**, with two issuers in one
  server: `platform` for WeldSuite's users and `staff` for WeldSuite's own
  console. Each has its own users, sessions, signing keys and clients.
- The **sign-in screens and account pages**, served from WeldID's own host
  (`auth.<domain>`) for every client: web, mobile, desktop, the staff console
  and Grafana. Passwords never touch the app's origin.
- **Credentials and sessions**: passwords (Argon2id) and email codes; TOTP,
  passkeys and recovery codes; Google, Microsoft and Apple sign-in; enterprise
  SSO over OIDC and SAML on a DNS-proven domain.
- An **admin API** and event feed that WeldSuite's backend uses to look up and
  manage users.
- **MCP clients** (Claude, ChatGPT, Cursor, …): client ID metadata documents
  (with `private_key_jwt` keys on the document's own origin, as ChatGPT
  uses), dynamic registration, consent, RFC 8707 resource indicators, and a
  tenant selection step in which WeldSuite asks which workspace the
  connection is for.

## What WeldID is not

- **A workspace or membership store.** WeldID knows people, not workspaces.
  Tokens carry no workspace claim, except the opaque `tenant` WeldSuite itself
  chose for an MCP client's grant (the tenant selection step); WeldSuite
  checks membership on every request.
- **A general identity platform.** It has no multi-instance mode, no scripting
  hooks, no LDAP, no SMS codes, no token exchange, no device flow, no
  impersonation and no SCIM. Each of these is a source of security advisories
  in other servers, and each would need its own design review.
- **Ready for installs outside WeldSuite yet.** See the status below.

## Status

**Pre-1.0.** WeldSuite's EU installs sign in through WeldID, but it has not
yet had its outside security review. Until 1.0, don't use it to protect
accounts outside a WeldSuite install.

- All four groups of sign-in methods that 1.0 needs are built: passwords and
  email codes; TOTP and passkeys; Google, Microsoft and Apple; enterprise SSO
  over OpenID Connect and SAML 2.0.
- What 1.0 still needs: the outside security review (SAML in particular; its
  scope is [docs/pentest-scope.md](docs/pentest-scope.md)) with its findings
  fixed, and OpenID certification ([docs/certification.md](docs/certification.md)).
- Releases are pre-releases, `v0.1.0-alpha.N`. SECURITY.md says which ones get
  security fixes.
- The design and the reasons for it are in [ARCHITECTURE.md](ARCHITECTURE.md),
  [THREAT-MODEL.md](THREAT-MODEL.md) and [docs/rules.md](docs/rules.md). The
  decision record, ADR SEC-019, is in WeldSuite's internal documentation,
  which is not public.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
Never in a public issue.

- [THREAT-MODEL.md](THREAT-MODEL.md): assets, attackers, trust boundaries, and
  the decision that counters each threat.
- [docs/rules.md](docs/rules.md): one rule per bug class found in Zitadel's 88
  published advisories, where each rule is enforced, and the test that proves
  it.
- [docs/conformance.md](docs/conformance.md): how the OpenID Foundation
  conformance suite runs against WeldID.
- [docs/certification.md](docs/certification.md): what OpenID certification
  would take (profiles, paperwork, fee).
- [docs/pentest-scope.md](docs/pentest-scope.md): the scope of the outside
  review before 1.0.

## Layout

```
bins/weldid/            the `weldid` binary: serve, migrate, keys, admin, check-config
crates/
  weldid-core/          ids, issuers, config, crypto helpers, passwords, codes,
                        factors, and the sign-in assessment
  weldid-store/         Postgres schema (migrations/), repositories, test database harness
  weldid-mail/          mailer, the auth email catalog (en, nl)
  weldid-ui/            page templates, stylesheet, small TS modules, i18n (en, nl)
  weldid-server/        HTTP: OIDC endpoints, sign-in flows, account pages,
                        admin API, middleware, signing keys, rate limits
deploy/helm/weldid/     the Helm chart
Dockerfile              the container image (distroless, non-root)
docs/                   security rules, conformance, certification, pentest scope
.github/workflows/      CI, daily dependency audit, conformance, fuzzing, Helm, release
                        (CodeQL runs as GitHub's default setup, extended queries)
deny.toml               dependency policy (cargo-deny)
```

[ARCHITECTURE.md](ARCHITECTURE.md) is the contract between the crates.

## Building

The Rust toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on
first use.

```sh
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo deny check --warn unmaintained     # needs: cargo install cargo-deny --locked
```

These are the checks CI runs on every pull request
(`.github/workflows/ci.yml`).

SAML signatures go through `samael` on xmlsec1, so Linux and macOS builds
need its C libraries: `apt install libxmlsec1-dev libxml2-dev libssl-dev
pkg-config libclang-dev` (Debian, Ubuntu) or `brew install libxmlsec1
pkg-config` (macOS). Windows builds leave SAML out: everything else builds
and runs there, and a SAML sign-in is refused. The SAML tests run on Linux
and macOS only; `fuzz/` holds the fuzz targets, one per parser of outside
input (`cargo +nightly fuzz run id_token`; see [docs/fuzzing.md](docs/fuzzing.md)).

Build output goes to `target/` in the checkout. To keep it elsewhere, for
example on a faster disk, set `CARGO_TARGET_DIR` in your own shell. The
repository does not set it.

## Tests and Postgres

Tests that need a database get a fresh, migrated one per test from the harness
in `weldid-store` (cargo feature `testing`):

- **With `WELDID_TEST_DATABASE_URL` set**, the harness connects to that server
  and creates one database per test. The user in the URL needs `CREATEDB`. CI
  runs Postgres 17 this way.

  ```sh
  docker run -d --name weldid-pg -p 5432:5432 \
    -e POSTGRES_USER=weldid -e POSTGRES_PASSWORD=weldid -e POSTGRES_DB=weldid \
    postgres:17
  export WELDID_TEST_DATABASE_URL=postgres://weldid:weldid@127.0.0.1:5432/weldid
  cargo test --workspace --all-features
  ```

- **Without it**, the harness starts an embedded Postgres per test process.
  The binaries are downloaded once (from theseus-rs/postgresql-binaries) and
  cached. Set `WELDID_PG_EMBEDDED_DIR` to choose where the binaries and data
  directories go.

Each test database is dropped when the test ends; leftovers from killed runs
are cleaned up by the next run.

## Running locally

The `weldid` commands arrive in phase 1. Once they do, a local server needs
Postgres, an SMTP server that catches mail, a config file and a master key.

1. Start Postgres (as above) and [Mailpit](https://mailpit.axllent.org/) for
   mail:

   ```sh
   docker run -d --name weldid-mail -p 1025:1025 -p 8025:8025 axllent/mailpit
   ```

2. Write `weldid.toml`. The full format is in
   [ARCHITECTURE.md § Configuration](ARCHITECTURE.md#configuration). A minimal
   local file:

   ```toml
   public_url = "http://localhost:8080"
   listen = "127.0.0.1:8080"
   ops_listen = "127.0.0.1:9090"
   trusted_proxy_hops = 0

   [mail]
   from = "WeldID <no-reply@example.com>"

   [passkeys]
   rp_id = "localhost"

   [[clients]]
   issuer = "platform"
   id = "local-spa"
   kind = "public"
   redirect_uris = ["http://localhost:3000/auth/callback"]
   post_logout_redirect_uris = ["http://localhost:3000/"]
   grant_types = ["authorization_code", "refresh_token"]
   scopes = ["openid", "profile", "email", "offline_access"]
   audience = ["weldsuite-api"]
   first_party = true
   ```

3. Set the secrets in your environment. Never commit them; `.env` files are
   ignored by git.

   ```sh
   export WELDID_DATABASE_URL=postgres://weldid:weldid@127.0.0.1:5432/weldid
   export WELDID_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"
   export WELDID_SMTP_URL='smtp://127.0.0.1:1025?tls=none'  # a local catcher such as Mailpit
   # WELDID_VALKEY_URL is optional; without it rate limits are per process.
   ```

   Keep the master key for as long as you keep the database: it seals the
   signing keys, and without it they can't be read.

4. Check the config, migrate and start:

   ```sh
   cargo run -p weldid -- check-config --config weldid.toml
   cargo run -p weldid -- migrate --config weldid.toml
   cargo run -p weldid -- serve --config weldid.toml
   ```

   Discovery is then at
   <http://localhost:8080/.well-known/openid-configuration>, and the mail
   WeldID sends shows up in Mailpit at <http://localhost:8025>.

Browsers treat `http://localhost` as a secure context, so WeldID's `__Host-`
cookies work there without TLS. Anywhere else, WeldID runs behind a proxy that
terminates TLS.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A weakness in WeldID goes through
[SECURITY.md](SECURITY.md), never an issue or a pull request.

## Licence

WeldID is licensed under the GNU Affero General Public License, version 3 only
([LICENSE](LICENSE)). If you run a modified WeldID as a network service, the
AGPL requires you to offer its source to the people who use it.

WeldSuite also offers WeldID under a commercial licence, like the rest of the
platform. Ask WeldSuite if the AGPL does not work for you.

The WeldSuite name and logo, which WeldID's pages and emails show, are
trademarks and are not covered by the AGPL; see WeldSuite's
[trademark policy](https://github.com/weldsuite/weldsuite/blob/main/TRADEMARK.md).
