# OpenID conformance testing

WeldID's OIDC endpoints are tested with the OpenID Foundation's conformance
suite, the same suite used for OpenID certification. This document describes
which test plans run, how the suite is started, what WeldID is configured
with, and what the first runs settled.

The workflow is `.github/workflows/conformance.yml`; the files it uses are in
`tests/conformance/`. It runs on pull requests that touch the protocol code
(`crates/weldid-server/src/oidc/`, `signin/`, `middleware/`, `clients.rs`,
`keys.rs`, `tokens.rs`, `crates/weldid-core/`, the migrations, the sign-in
templates, `tests/conformance/` and the workflow), once a week on `main`
(Monday morning), and by hand. Not nightly: a run takes about 20 runner
minutes, and Actions minutes in this private repository cost money; the pull
request runs catch what a change breaks, and the weekly run catches the rest
(a new suite image, a dependency).

## The suite

- Source: <https://gitlab.com/openid/conformance-suite>. It is a Java server
  with a MongoDB database, an nginx front end, and a Python script,
  `scripts/run-test-plan.py`, that runs test plans through its API.
- Pinned to a release tag and checked against its commit: `release-v5.3.4`
  (commit `23353b36957d6466010de767c812d2c91ed37638`, 2026-10-26). Bump the
  pin deliberately, in its own PR, and read the suite's changes for new or
  stricter checks.
- Started with the suite's own `docker-compose-localtest.yml`, the file its
  CI uses to test a local OpenID provider. In that setup the suite is
  reachable inside the compose network at `https://nginx:8443`, which is also
  the base of the redirect URIs it uses. Its `server` service also starts the
  suite's own sample provider (`oidcc-provider`); WeldID's runs ignore it.

## Test plans

| Plan | Variants | Certification profile | From |
|---|---|---|---|
| `oidcc-basic-certification-test-plan` | `[server_metadata=discovery][client_registration=static_client]` | Basic OP | Phase 1 |
| `oidcc-config-certification-test-plan` | none | Config OP | Phase 1 |
| `oidcc-rp-initiated-logout-certification-test-plan` | `[response_type=code][client_registration=static_client]` | RP-Initiated OP | Phase 1 |
| `oidcc-dynamic-certification-test-plan` | `[response_type=code]` | Dynamic OP | Phase 4, when dynamic client registration lands |

The plans fix the other variants themselves: Basic and RP-initiated logout
use `response_type=code`, `client_secret_basic` and the default response mode,
and Basic runs one test (`oidcc-server-client-secret-post`) with
`client_secret_post`, which the certification profile requires.
Implicit, hybrid, form post, front-channel and back-channel logout plans are
not run, because WeldID does not support those features.

When the Dynamic OP plan is added, its clients are registered by the suite
instead of the config, and the plan's variant becomes
`[client_registration=dynamic_client]` for the other plans too, if WeldID
wants to certify both ways. Read the plan's module list at that time: it tests
registration features (`jwks_uri`, `request_uri`, sector identifiers) that
WeldID may not support. Each one is either built or listed as an expected
failure with a reason.

## Decisions

The conflicts between WeldID's design and the suite are settled (see
ARCHITECTURE.md, "OIDC" and "Signing keys"):

1. **PKCE.** The suite's OIDCC tests never send `code_challenge`. A
   confidential client may set `require_pkce = false`; `weldid check-config`
   refuses it for public clients, the server logs a warning at start for
   every client that has it, and only the conformance clients set it. A code
   issued without a challenge is refused at the token endpoint when a
   `code_verifier` is sent (a downgrade attempt).
2. **RS256.** Each issuer has an RS256 key (RSA 3072) next to its ES256 key.
   ID tokens are RS256 unless a client sets `id_token_alg = "ES256"`; access
   tokens are always ES256. Discovery lists both.
3. **`client_secret_post`.** The Basic OP profile tests both secret methods.
   A confidential client may use `auth_method = "client_secret_post"`; each
   client authenticates only with the method its config names, so a
   `client_secret_basic` client's secret is still refused in a form body.
   The conformance suite gets a third client, `conformance3`, for that one
   test.

Whether WeldID gets certified at 1.0 is a separate question (the
certification has a fee). The suite runs in CI either way.

## What WeldID needs

All of it is in `tests/conformance/`:

| File | What |
|---|---|
| `weldid.toml` | WeldID's config: `public_url = "https://weldid.test"`, self-registration off, two confidential `client_secret_basic` clients (`conformance1`, `conformance2`, the second for the "code of another client" test) and one `client_secret_post` client (`conformance3`) with the suite's redirect URIs, `require_pkce = false`, `first_party = true` (no consent screen), RS256 ID tokens |
| `compose.yml` | A second compose file after the suite's: `weldid-db` (Postgres 17), `mailpit`, `weldid` (the image built from this checkout), `weldid-tls` (Caddy with a certificate from its own CA, network alias `weldid.test`, forwarding to WeldID's public listener, so the Host check and `trusted_proxy_hops = 1` behave as in production), and the mount of `tests/conformance` at `/weldid` in the suite's `test` container |
| `Caddyfile` | The TLS proxy |
| `weldid.json` | The suite's config, with `{CLIENT1_SECRET}`, `{CLIENT2_SECRET}`, `{CLIENT3_SECRET}`, `{TEST_USER_EMAIL}` and `{TEST_USER_PASSWORD}` filled in per run into `run/weldid.json` |
| `expected-failures.json`, `expected-skips.json` | Results that are known and accepted, each with a reason |

Secrets are generated per run and never stored: `WELDID_MASTER_KEY`, the three
client secrets and the test user's password. They go into `run/weldid.env`
(read by the `weldid` service) and `run/weldid.json`, are masked in the log,
and `run/` is deleted before the artifact is uploaded. The suite verifies no
certificate in dev mode (`CONFORMANCE_DEV_MODE=1`), so Caddy's own CA is
enough.

**The test user** is inserted into the database after the migration: a
platform user with a verified email and an Argon2id password hash made on the
runner with `argon2-cffi` (`weldid admin user create` makes users without a
password, who set one through "forgot password", which the suite can't
follow). WeldID verifies any Argon2id hash within its limits.

The suite asks for the `address` and `phone` scopes in two tests. WeldID
doesn't support them; those tests are expected skips.

## The suite's configuration

`weldid.json` follows the suite's own CI config for a local provider
(`.gitlab-ci/local-provider-oidcc-conformance-config.json`):

- `browser` drives the suite's headless browser (HtmlUnit; WeldID's sign-in
  pages work without JavaScript). An authorization goes to `P/login?ar=`:
  the email page (field `email`, the form posting to `/login`), then the
  methods page (field `password`, the form posting to `/login/password`).
  Both steps are optional, so an authorization of a signed-in browser goes
  straight to the callback. Each step fills what it finds and clicks the
  first submit button of a form posting to `/login` or `/login/password`.
- Sign-out: with an `id_token_hint` of the browser's session WeldID signs out
  at once and redirects; otherwise the confirmation page (its form posts to
  `/oauth/logout`) is clicked.
- `override` handles the tests that end in the suite's REVIEW state because
  certification wants a screenshot: `oidcc-prompt-login` and
  `oidcc-max-age-1` (the sign-in page, "Welcome"), the redirect URI tests
  (WeldID's error page, "…return address doesn't match…"), the bad
  `post_logout_redirect_uri` and `id_token_hint` logout tests (the error
  pages), and the logout tests without `post_logout_redirect_uri` (confirm,
  then the sign-in page). Each uploads a placeholder image
  (`update-image-placeholder`), as the suite's own CI does.

What the first runs settled:

- `oidcc-rp-initiated-logout-no-id-token-hint`: the suite sends
  `post_logout_redirect_uri` and `state` without `client_id`, which WeldID
  answers with the error page, as the override expects.
- `oidcc-ensure-request-object-with-redirect-uri` sends a request object with
  a valid `redirect_uri` and an invalid one outside it. WeldID doesn't read
  request objects, so it shows the error page (allowed by the test); an
  override expects it, as for the other redirect URI tests.
- The code reuse tests pass: a second use of a code marks it, and userinfo
  then refuses the access tokens its client got in that session up to the
  reuse (`oidcc-codereuse-30seconds` checks that).
- The suite signs in about fifty times from one address in a few minutes.
  WeldID counts every credential check against the sign-in limits before it
  runs and gives the count back when it succeeds (rule 4), so only failed
  guesses add up.
- `acr_values=1 mfa` (`oidcc-ensure-request-with-acr-values-succeeds`) lists
  the values the client accepts: `1` is among them, so a password is enough.
- `expected-failures.json` and `expected-skips.json` take `variant` and
  `configuration-filename` as `*`. Each entry says why; all but one are
  features rule 17 leaves out (address and phone, most profile claims, the
  `claims` parameter, request objects). The exception is the warning that the
  ID token carries `email` for scope `email`: that is by design
  (ARCHITECTURE.md, "OIDC"; the WeldSuite platform app reads the person from
  the ID token), and OIDC Core 5.4 allows it.
- The tests that end in REVIEW (a screenshot for certification) are the ones
  the overrides above upload a placeholder for; `run-test-plan.py` accepts
  them.

An unexpected failure, warning or skip fails the job.

## Steps in CI

1. Check out WeldID, and the suite at the pinned tag; fail if the tag no
   longer points at the pinned commit.
2. Build the suite's server jar as its own CI does (Maven cache kept between
   runs).
3. Build WeldID's image from this checkout: `docker build -t
   weldid:conformance .`
4. Generate the per-run secrets, write `run/weldid.env` and `run/weldid.json`,
   and run `weldid check-config` against them.
5. Start `weldid-db` and `mailpit`, run `weldid migrate`, insert the test
   user.
6. Start the suite (`nginx`, `server`) and WeldID (`weldid`, `weldid-tls`),
   and wait until `https://weldid.test/.well-known/openid-configuration` and
   `https://nginx:8443/` answer from inside the network.
7. Run the three plans from the suite's `test` container, which sets
   `CONFORMANCE_SERVER=https://nginx:8443/` and `CONFORMANCE_DEV_MODE=1`:

   ```sh
   docker compose -f conformance-suite/docker-compose-localtest.yml \
     -f tests/conformance/compose.yml run --rm --no-deps --entrypoint python3 test \
     scripts/run-test-plan.py \
       --expected-failures-file /weldid/expected-failures.json \
       --expected-skips-file /weldid/expected-skips.json \
       --export-dir /weldid/results \
       "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" /weldid/run/weldid.json \
       "oidcc-config-certification-test-plan" /weldid/run/weldid.json \
       "oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]" /weldid/run/weldid.json
   ```

8. Always, also on failure: collect the logs of `server`, `weldid`,
   `weldid-tls` and `weldid-db`, stop the stack, delete `run/`, and upload
   the exported results and the logs as an artifact.

## Running it locally

The same steps work on a workstation with Docker (set
`COMPOSE_PROJECT_NAME=conformance` and `WELDID_CONFORMANCE_DIR` to the
absolute path of `tests/conformance`, as the workflow does). To watch a run,
start the stack (steps 1 to 6), publish the suite's port 8443, add
`127.0.0.1 nginx` and `127.0.0.1 weldid.test` to the hosts file, and open
`https://nginx:8443/` to start plans by hand from the suite's web UI.
