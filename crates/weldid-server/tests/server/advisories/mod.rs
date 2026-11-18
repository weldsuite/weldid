//! One module per bug class of docs/rules.md, for the tests that check a
//! class across the whole server rather than one endpoint: `c01_host` is
//! class 1, and so on. They live in the server's test binary (one binary
//! links once) and are named `server::advisories::c01_host::…` in the
//! rules table.

mod c01_host;
mod c10_xss;
mod c15_enumeration;
mod c19_errors;
