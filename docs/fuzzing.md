# Fuzzing

Every parser that reads input from outside WeldID has a fuzz target under
`fuzz/` (cargo-fuzz, libFuzzer). A target checks two things: that the
parser never panics, and that whatever it accepts holds the rule it
enforces. Rule 7 of [rules.md](rules.md) requires fuzzed parsers. The
others the targets cover are listed below.

| Target | What it reads | What an accepted input must hold |
|---|---|---|
| `saml_response` | A SAML response, as an IdP posts it to the ACS | Never accepted: the IdP's key is made in the fuzzing process, so an accepted response would be a forgery (rule 7) |
| `saml_metadata` | An IdP's SAML metadata, as an admin imports it | Within the profile's limits: an entity id, one or more certificates (at most the maximum), an http(s) SSO URL |
| `id_token` | An outside provider's ID token (the first byte picks one of three modes) | **Token**: never accepted against a key set whose private key never leaves the process. **Claims**, signed with that key: the exact issuer, an audience holding the client id (`azp` with several), the nonce, `exp` and `iat` within their limits, `nbf` passed. **Key set**, with a valid token: accepted only through an EC key (rule 7) |
| `provider_documents` | A provider's JWKS, its discovery document, its token response, and Apple's unsigned `user` field | At most 100 RSA or EC keys for RS256 or ES256, never a symmetric one. Discovery names the issuer it was fetched for, and its endpoints are https with no credentials, fragment or internal address literal (rule 11). An ID token only from a 200 JSON `id_token`. Apple's name parts are short, trimmed, with no control characters |
| `client_input` | Client registration requests and client ID metadata documents (RFC 7591), email addresses, SSO domains and workspace references | Redirect URIs are https or loopback and never WeldID's own origin (rule 9); a one-line visible client name (rule 10); only allowed scopes. An email parses again, in its normalised and display forms, to the same key (rule 15). A domain is lowercase ASCII and normalises to itself (rule 6) |
| `request_params` | The parameters of the OAuth endpoints (a query string or form body) and the request's cookies (session, binding, language) | A name sent twice yields no value, so no handler reads one of two `redirect_uri`s or `client_id`s (RFC 6749 3.1; rules 8 and 9); a value only for a name sent once, and that value. A cookie read is the first of exactly that name, trimmed, without a `;` (rule 5) |

`fuzz/seeds/<target>/` holds a few valid inputs per target, so a run starts
from documents that reach the checks instead of the first parse error. The
SAML targets have none yet. A seed's first byte is the mode byte (see each
target's header).

## Running a target

Linux or macOS, with a nightly toolchain, cargo-fuzz and the C libraries
SAML needs (see the README):

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run id_token fuzz/corpus/id_token fuzz/seeds/id_token -- -max_total_time=600
cargo +nightly fuzz list                     # every target
```

New inputs that reach new code go into the first directory
(`fuzz/corpus/<target>`, not committed). On Windows, run the same commands in
a Linux container (`rust:1-bookworm` plus `libxmlsec1-dev libxml2-dev
libssl-dev pkg-config libclang-dev clang`, nightly and cargo-fuzz). Keep the
target directory and corpus on a disk with room: a build of all targets
takes a few GB.

## In CI

The `Fuzz` workflow (`.github/workflows/fuzz.yml`) runs every target for
five minutes. It runs weekly on `main` (Sundays) and by hand (Actions →
Fuzz → Run workflow, with the seconds per target and optionally the
targets). It never runs on pull requests, because Actions minutes cost
money on the private repository. Run the relevant target locally before
merging a parser change. The corpus is kept between runs.

## A crash

The run fails and uploads the input as the `fuzz-artifacts` artifact.

1. Reproduce it: `cargo +nightly fuzz run <target> path/to/crash-…`.
2. Minimise it: `cargo +nightly fuzz tmin <target> path/to/crash-…`.
3. Fix the parser. Add the minimised input as a regression test next to
   the parser (a unit test, or a fixture in the crate's tests), so CI
   keeps it without fuzzing.
4. If the crash could be triggered from outside (a panic in a request
   handler, an accepted forgery), treat it as a vulnerability:
   [SECURITY.md](../SECURITY.md).

## Adding a target

A new parser of outside input gets a target in the same PR: a file in
`fuzz/fuzz_targets/`, a `[[bin]]` in `fuzz/Cargo.toml`, a few seeds, a
row here, and the target named in the rule's row of rules.md. Code that is
private to a crate is reached through that crate's `testing` feature (see
`weldid_federation::fuzzing`), never by making it public.

## Runs so far

| Date | Where | Targets, time each | Executions | Found |
|---|---|---|---|---|
| 2026-11-18 | Local, Linux container (ASan, `-fork=4`, all targets at once) | `client_input`, 15 min | 24.8 million | Nothing |
| 2026-11-18 | same | `id_token`, 15 min | 17.8 million | Nothing |
| 2026-11-18 | same | `saml_metadata`, 15 min | 95 million | Nothing |
| 2026-11-18 | same | `saml_response`, `request_params`, `provider_documents`, twice 15 min | 0.8, 0.3 and 16.6 million before stopping | Heap corruption in each (bad frees, a jump to address 0, a pointer-sized slice index), none of it reproducible: every saved input passes 8 runs out of 8. Two of the crashes were in code with no `unsafe` and no C (`Params` dropping a `Vec<String>`, JSON parsing), and rustc itself crashed with segmentation faults and heap corruption on the same machine, on Windows and in Linux. Put down to that machine; see the next row |
| 2026-11-18 | GitHub runner (the `Fuzz` workflow, one process per target) | `saml_response`, 8 min | 8.8 million | Nothing |
| 2026-11-18 | same | `request_params`, 8 min | 3.2 million | Nothing |
| 2026-11-18 | same | `provider_documents`, 8 min | 12.3 million | Nothing. (The first run stopped on the target's own assertion: the discovery parser accepts a document with invalid UTF-8 in a member WeldID doesn't read, which serde skips unchecked. Every member WeldID reads is still a valid string; the target was too strict, and the input is a seed now) |

A crash that doesn't reproduce from its input, on a machine that also
crashes compilers, is not a finding. A crash that reproduces, or one that
recurs on a GitHub runner, is.
