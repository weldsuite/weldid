# OpenID conformance testing

WeldID's OIDC endpoints are tested with the OpenID Foundation's conformance
suite, the same suite used for OpenID certification. It runs in CI on every
change to the OIDC code once the server exists (phase 1). This document is the
plan: which test plans, how the suite is started, what WeldID must be
configured with, and the decisions still open.

The workflow is `.github/workflows/conformance.yml`. Until the server can
start, it is a stub that runs only when started by hand and stops at its first
TODO.

## The suite

- Source: <https://gitlab.com/openid/conformance-suite>. It is a Java server
  with a MongoDB database, an nginx front end, and a Python script,
  `scripts/run-test-plan.py`, that runs test plans through its API.
- Pinned to a release tag and checked against its commit. Start with
  `release-v5.3.4` (commit `23353b36957d6466010de767c812d2c91ed37638`,
  2026-10-26). Bump the pin deliberately, in its own PR, and read the suite's
  changes for new or stricter checks.
- Started with the suite's own `docker-compose-localtest.yml`, the file its
  CI uses to test a local OpenID provider. In that setup the suite is
  reachable inside the compose network at `https://nginx:8443`, which is also
  the base of the redirect URIs it uses.

## Test plans

| Plan | Variants | Certification profile | From |
|---|---|---|---|
| `oidcc-basic-certification-test-plan` | `[server_metadata=discovery][client_registration=static_client]` | Basic OP | Phase 1 |
| `oidcc-config-certification-test-plan` | none | Config OP | Phase 1 |
| `oidcc-rp-initiated-logout-certification-test-plan` | `[response_type=code][client_registration=static_client]` | RP-Initiated OP | Phase 1 |
| `oidcc-dynamic-certification-test-plan` | `[response_type=code]` | Dynamic OP | Phase 4, when dynamic client registration lands |

The plans fix the other variants themselves: Basic and RP-initiated logout
use `response_type=code`, `client_secret_basic` and the default response mode.
Implicit, hybrid, form post, front-channel and back-channel logout plans are
not run, because WeldID does not support those features.

When the Dynamic OP plan is added, its clients are registered by the suite
instead of the config, and the plan's variant becomes
`[client_registration=dynamic_client]` for the other plans too, if WeldID
wants to certify both ways. Read the plan's module list at that time: it tests
registration features (`jwks_uri`, `request_uri`, sector identifiers) that
WeldID may not support. Each one is either built or listed as an expected
failure with a reason.

## Open decisions before the suite can pass

Two of WeldID's design choices conflict with what the suite tests. Both need
a decision, recorded in ARCHITECTURE.md (and docs/rules.md where a rule
changes), before the conformance job can be required.

1. **PKCE.** WeldID requires PKCE (S256) from every client
   (ARCHITECTURE § OIDC, rule 8). The suite's OIDCC server tests never send
   `code_challenge`, so every code flow fails with `invalid_request`. One of
   them, `oidcc-ensure-request-without-nonce-succeeds-for-code-flow`, also
   sends no `nonce`. Options:
   - a per-client setting that lets a **confidential** client skip PKCE,
     refused by `weldid check-config` for public clients, logged at start,
     and set only on the conformance clients;
   - keep PKCE mandatory and run the suite with a local patch that adds PKCE.
     Useful as a regression test, but the results are not certifiable;
   - keep PKCE mandatory and drop certification. The suite still runs, with
     the code-flow tests listed as expected failures.
2. **RS256.** WeldID signs with ES256 only. OpenID Connect Core §15.1 makes
   RS256 for ID tokens mandatory for every OP, and the suite's discovery check
   fails when `id_token_signing_alg_values_supported` does not list `RS256`.
   Options: an RS256 key per issuer used only for ID tokens of clients that
   ask for it (a second key type to generate, seal, rotate and publish), or
   accept the failure and skip certification of the Config and Basic
   profiles.

Whether WeldID gets certified at 1.0 is itself an open question in the plan
(the certification has a fee). The suite runs in CI either way.

## What WeldID needs

**A reachable HTTPS address.** WeldID joins the suite's compose network as
`weldid.test`, behind a small TLS proxy (Caddy or nginx) with a self-signed
certificate. The suite's own CI uses a self-signed certificate for its local
provider (`.gitlab-ci/local-provider-oidcc.crt`), so no trusted CA is needed.
The proxy forwards to WeldID's public listener, so WeldID's Host check and
`trusted_proxy_hops = 1` behave as in production.

**Postgres.** A `postgres:17` service on the same network, migrated with
`weldid migrate --config /etc/weldid/weldid.toml` before the tests start.

**Configuration** (`weldid.toml`, mounted into the WeldID container):

```toml
public_url = "https://weldid.test"
listen = "0.0.0.0:8080"
ops_listen = "0.0.0.0:9090"
trusted_proxy_hops = 1

[mail]
from = "WeldID conformance <no-reply@weldid.test>"

[passkeys]
rp_id = "weldid.test"

[issuers.platform]
self_registration = false
mfa = "optional"

# Two clients: the Basic plan uses the second one to check that a code issued
# to one client can't be redeemed by another.
[[clients]]
issuer = "platform"
id = "conformance1"
kind = "confidential"
auth_method = "client_secret_basic"
redirect_uris = ["https://nginx:8443/test/a/weldid/callback"]
post_logout_redirect_uris = ["https://nginx:8443/test/a/weldid/post_logout_redirect"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["conformance"]
first_party = true

[[clients]]
issuer = "platform"
id = "conformance2"
kind = "confidential"
auth_method = "client_secret_basic"
redirect_uris = ["https://nginx:8443/test/a/weldid/callback"]
post_logout_redirect_uris = ["https://nginx:8443/test/a/weldid/post_logout_redirect"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["conformance"]
first_party = true
```

- The redirect URIs are `{suite base}/test/a/{alias}/callback` and
  `{suite base}/test/a/{alias}/post_logout_redirect`, with the alias `weldid`
  from the suite config below.
- `first_party = true` skips the consent screen, so the browser automation
  has one page less to handle.
- The client secrets come from `WELDID_CLIENT_SECRET_CONFORMANCE1` and
  `WELDID_CLIENT_SECRET_CONFORMANCE2`: random values generated per CI run,
  passed to WeldID and written into the suite config. They are never stored.
- `WELDID_MASTER_KEY` is generated per run as well. `WELDID_SMTP_URL` points
  at a Mailpit container; the password tests don't need mail.
- The suite asks for the `address` and `phone` scopes in two tests. WeldID
  doesn't support them; those tests are expected skips.

**A test user** with a verified email and a password, created after the
migration. How depends on the `weldid admin` command (phase 1, TODO).

## The suite's configuration

`tests/conformance/weldid.json` in this repository (created in phase 1):

```json
{
  "alias": "weldid",
  "description": "WeldID CI",
  "server": {
    "discoveryUrl": "https://weldid.test/.well-known/openid-configuration"
  },
  "client": {
    "client_id": "conformance1",
    "client_secret": "{CLIENT1_SECRET}"
  },
  "client2": {
    "client_id": "conformance2",
    "client_secret": "{CLIENT2_SECRET}"
  },
  "browser": [
    {
      "match": "https://weldid.test/oauth/authorize*",
      "tasks": [
        {
          "task": "Email",
          "optional": true,
          "match": "https://weldid.test/login*",
          "commands": [
            ["text", "name", "email", "{TEST_USER_EMAIL}"],
            ["click", "id", "TODO-email-submit"]
          ]
        },
        {
          "task": "Password",
          "optional": true,
          "match": "https://weldid.test/login*",
          "commands": [
            ["text", "name", "password", "{TEST_USER_PASSWORD}"],
            ["click", "id", "TODO-password-submit"]
          ]
        },
        {
          "task": "Verify Complete",
          "match": "*/test/*/callback*",
          "commands": [["wait", "id", "submission_complete", 10]]
        }
      ]
    },
    {
      "match": "https://weldid.test/oauth/logout*",
      "tasks": [
        {
          "task": "Confirm sign-out",
          "optional": true,
          "match": "https://weldid.test/oauth/logout*",
          "commands": [["click", "id", "TODO-logout-confirm"]]
        },
        {
          "task": "Verify Complete",
          "match": "*/test/*/post_logout_redirect*"
        }
      ]
    }
  ]
}
```

- `browser` drives the suite's headless browser (HtmlUnit). The field names
  and element ids come from `weldid-ui`'s templates; they are TODO until the
  sign-in pages exist. WeldID's sign-in pages work without JavaScript, which
  HtmlUnit needs.
- The `{…}` placeholders are filled in by the workflow from the per-run
  secrets before the suite starts.
- Some tests end in the suite's REVIEW state because certification wants a
  screenshot: `oidcc-prompt-login`, `oidcc-max-age-1`, `oidcc-display-page`,
  `oidcc-display-popup`, and the logout tests that stop on WeldID's
  confirmation page. The suite's own CI config handles these with an
  `override` block per test that uploads a placeholder image
  (`"update-image-placeholder-optional"`); `weldid.json` does the same.
- `tests/conformance/expected-failures.json` and `expected-skips.json` list
  the results that are known and accepted, each with a reason. Generate the
  first version from a run with `--verbose`, which prints a template, then
  review every entry. An unexpected failure, warning or skip fails the job.

## Steps in CI

`.github/workflows/conformance.yml` runs these steps. It is `workflow_dispatch`
only until phase 1, then also runs on pull requests that touch
`crates/weldid-server/src/oidc/`, `crates/weldid-core/`, the templates of the
sign-in pages, or `tests/conformance/`, and nightly on `main`.

1. Check out WeldID, and the suite at the pinned tag. Fail if the tag no
   longer points at the pinned commit.

   ```sh
   git clone --depth 1 --branch release-v5.3.4 \
     https://gitlab.com/openid/conformance-suite.git conformance-suite
   test "$(git -C conformance-suite rev-parse HEAD)" = 23353b36957d6466010de767c812d2c91ed37638
   ```

2. Build the suite's server jar as its own CI does (Maven cache kept between
   runs):

   ```sh
   docker run --rm -v "$PWD/conformance-suite:/work" -v "$HOME/.m2:/root/.m2" \
     -w /work maven:3-eclipse-temurin-21 \
     mvn -B -Dmaven.test.skip -Dpmd.skip clean package
   ```

3. Build WeldID's image from this checkout: `docker build -t weldid:conformance .`

4. Generate the per-run secrets (master key, two client secrets, the test
   user's password), render `weldid.toml` and `weldid.json` with them, and
   mask them in the log.

5. Start everything with the suite's compose file plus WeldID's override,
   `tests/conformance/compose.yml` (TODO, phase 1). The override adds
   `weldid-db` (Postgres 17), `weldid` (the image, the config and the
   secrets), `weldid-tls` (the proxy, network alias `weldid.test`) and
   `mailpit`, and mounts `tests/conformance/` into the suite's `test`
   container. Relative paths in a second compose file resolve against the
   first file's directory, so the override uses absolute paths.

   ```sh
   docker compose -f conformance-suite/docker-compose-localtest.yml \
     -f tests/conformance/compose.yml up -d --build nginx server weldid-tls
   ```

6. Wait until `https://weldid.test/.well-known/openid-configuration` answers
   from inside the network, run `weldid migrate`, and create the test user.

7. Run the three plans from the suite's `test` container, which already sets
   `CONFORMANCE_SERVER=https://nginx:8443/` and `CONFORMANCE_DEV_MODE=1`:

   ```sh
   docker compose -f conformance-suite/docker-compose-localtest.yml \
     -f tests/conformance/compose.yml run --rm --entrypoint python3 test \
     scripts/run-test-plan.py \
       --expected-failures-file /weldid/expected-failures.json \
       --expected-skips-file /weldid/expected-skips.json \
       --export-dir /weldid/results \
       "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" /weldid/weldid.json \
       "oidcc-config-certification-test-plan" /weldid/weldid.json \
       "oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]" /weldid/weldid.json
   ```

8. Always, also on failure: upload the exported results and the logs of
   `server`, `weldid` and `weldid-tls` as an artifact, and stop the stack.

## Running it locally

The same steps work on a workstation with Docker. To watch a run, start the
stack (steps 1 to 6), publish the suite's port 8443, add `127.0.0.1 nginx` and
`127.0.0.1 weldid.test` to the hosts file, and open `https://nginx:8443/` to
start plans by hand from the suite's web UI.
