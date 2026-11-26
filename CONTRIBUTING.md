# Contributing to WeldID

Thanks for wanting to help. WeldID holds the passwords and sessions of every
WeldSuite install that runs it, so changes get a careful review, and some
kinds of change are out of scope.

## Security issues

Never in an issue, a pull request or a discussion. Report them privately, as
[SECURITY.md](SECURITY.md) describes.

## Before you start

- **Small fixes** (a bug with a test, docs, a typo): open a pull request.
- **Anything larger**: open an issue first, so we can agree on the approach
  before you spend time on it.
- **WeldID is small on purpose.** The README's "What WeldID is not" lists what
  it leaves out (LDAP, SMS codes, token exchange, device flow, scripting,
  impersonation, SCIM, …). Each is a class of security advisory in other
  servers. Adding one needs its own design review, a THREAT-MODEL.md update
  and rows in [docs/rules.md](docs/rules.md), so a pull request that adds one
  without that discussion won't be merged.

## Making a change

- Build, test and lint as the README's "Building" section shows. CI runs the
  same checks on every pull request: format, Clippy with warnings as errors,
  the tests, and `cargo deny`.
- [ARCHITECTURE.md](ARCHITECTURE.md) is the contract between the crates.
  Change it in the same commit as the code that changes the contract.
- A change that touches a security rule updates its row in
  [docs/rules.md](docs/rules.md) and the test that proves it.
- A merged migration (`crates/weldid-store/migrations/`) is never edited. Add
  a new one.
- Every user-visible string needs an entry in both `en` and `nl`
  (`crates/weldid-ui/locales/`, `crates/weldid-mail/catalog/`).
- Commit messages follow the existing style: `feat(oidc): …`,
  `fix(registration): …`, `test(fuzz): …`.

## Contributor License Agreement

WeldID is licensed under the AGPL-3.0, and WeldSuite also offers it under a
commercial licence. To make that possible, every contributor agrees to
WeldSuite's [Contributor License Agreement](https://github.com/weldsuite/weldsuite/blob/main/CLA.md).
The first time you open a pull request, the CLA assistant asks you to sign
it. It's a one-time step.

## Code of conduct

Everyone taking part follows WeldSuite's
[code of conduct](https://github.com/weldsuite/weldsuite/blob/main/CODE_OF_CONDUCT.md).
