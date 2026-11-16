# Browser smoke test

Runs the real `weldid` binary against Postgres and drives it with Chromium:
sign-up with email verification, the authorization code flow with PKCE, the
token exchange, userinfo, refresh rotation, authorization code reuse (which
must revoke what the code issued), silent `prompt=none`, RP-initiated logout,
password sign-in, emailed-code sign-in, and the enumeration rule on the
sign-in page.

It exists because router tests can't see what a browser does. The first run
found that `Referrer-Policy: no-referrer` makes browsers send `Origin: null`
on same-origin form posts, which the CSRF check refuses: every sign-in form
failed in a real browser while every router test passed.

## Run it

You need a Postgres you can create a database in, Node 22, and Playwright with
Chromium (`npm i playwright` somewhere on `NODE_PATH`).

```sh
createdb weldid_smoke
export WELDID_DATABASE_URL=postgres://…/weldid_smoke
export WELDID_MASTER_KEY=$(node -e "console.log(require('crypto').randomBytes(32).toString('base64'))")
export WELDID_SMTP_URL='smtp://127.0.0.1:2525?tls=none'

cd tests/e2e
node smtp-sink.cjs &                      # writes every mail to ./mail
weldid migrate --config weldid.toml
weldid serve --config weldid.toml &       # http://localhost:8080
node smoke.cjs                            # starts the app stand-in on 127.0.0.1:9000
```

Screenshots of each step land in `./shots`. The test plays the app
(`weldsuite-web`, redirect `http://127.0.0.1:9000/callback`) with a small HTTP
server, because Playwright's request routing doesn't see a navigation that
follows a form post's redirect.
