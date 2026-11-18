# Security policy

WeldID holds the passwords, sessions and signing keys of every WeldSuite
install that runs it. We want to hear about any weakness in it, and we will
work with you to fix it before it is made public.

## Supported versions

| Version | Supported |
|---|---|
| Before 1.0 | The latest pre-release (`v0.1.0-alpha.N`) and the latest commit on `main`. The repository is private until the outside review before 1.0 has passed |
| 1.x | The latest minor release. Security fixes ship as a patch release of that minor version |

When a release is no longer supported, its release notes say so.

## How to report

Use GitHub's private vulnerability reporting on this repository:
**Security → Report a vulnerability**
(<https://github.com/weldsuite/weldid/security/advisories/new>). The report
stays private between you and the maintainers until we publish an advisory.

<!-- MAINTAINER: add the security mailbox here before 1.0, for reporters who can't use GitHub. Do not publish this file without it. -->
**Email:** _to be added by the maintainer before 1.0._

Please do not open a public issue, pull request or discussion for a
vulnerability.

Every WeldID install serves `/.well-known/security.txt` (RFC 9116). By
default it points here; an operator lists their own security contact in
`[security_txt]` (see ARCHITECTURE.md, "Configuration"), so a report about
their install reaches them. A weakness in WeldID itself belongs here either
way.

Until the repository is public, private vulnerability reporting is not
available on it. The outside reviewers report through the channel agreed in
their engagement.

### What to include

- The version or commit you tested, and how WeldID was configured.
- The steps to reproduce, with requests and responses where you have them.
- What an attacker gains, and what they need first (an account, a client, a
  position on the network).
- Whether you have told anyone else, and any date you plan to publish.

A proof of concept helps. Please don't spend effort polishing it.

## What to expect

| Step | When |
|---|---|
| We acknowledge your report | Within 2 working days |
| We confirm or reject it, and agree the severity with you | As soon as we can reproduce it; we keep you updated at least weekly |
| Fix released, critical severity | Within 72 hours of confirming it |
| Fix released, high severity | Within 7 days of confirming it |
| Fix released, medium or low severity | In a regular release; we tell you the expected date when we confirm it |
| Advisory published | When the fix is released |

We rate severity with CVSS, as GitHub's advisory form does. For each published
advisory we request a CVE through GitHub, and we credit you by the name you
choose, unless you prefer not to be named.

We ask you to keep the details private until the fix is released, or until 90
days after your report, whichever comes first. If we need longer, we will say
why and agree a date with you.

## Safe harbour

We will not take legal action against you, or ask anyone else to, for security
research on WeldID that follows this policy. That means you:

- test against your own install, or one whose operator has given you
  permission. Do not test against `weldsuite.eu` or any other install you
  don't run without written permission from its operator;
- access, change or delete only data that belongs to you or to test accounts
  you created, and stop as soon as you reach anyone else's data;
- do not degrade the service for others: no denial-of-service tests, no mass
  sign-ups, no spam through WeldID's email;
- do not use social engineering, phishing or physical attacks;
- give us reasonable time to fix the issue before you publish it.

If you are unsure whether something is in scope or allowed, ask us first
through a private report.

## Scope

**In scope**

- The code in this repository: the `weldid` binary and its crates, the
  sign-in pages, account pages and emails, the OIDC and admin endpoints,
  social sign-in and enterprise SSO (OpenID Connect and SAML), and client
  registration (RFC 7591 and client ID metadata documents).
- The container image and Helm chart built from this repository.
- WeldID's default configuration, and configuration mistakes that WeldID
  should refuse but accepts (`weldid check-config`).
- Deviations from the OpenID Connect and OAuth 2.0 specifications that have a
  security impact.
- The design documents in this repository: `THREAT-MODEL.md` and
  `docs/rules.md`. A rule that doesn't prevent its bug class is a finding.

**Out of scope**

- WeldSuite itself, and other WeldSuite repositories. Report those to WeldSuite
  through its own security contact.
- Vulnerabilities in dependencies that WeldID does not reach. If WeldID does
  reach the vulnerable code, it is in scope.
- An install's own infrastructure: its Kubernetes cluster, ingress, database,
  mail server or DNS, unless WeldID's code or chart causes the problem.
- Findings that need an operator to act against their own install, such as
  reading the master key from the cluster.
- Findings that need a compromised device or browser of the victim.
- Missing hardening without a demonstrated impact: banner or version
  disclosure, missing headers on non-HTML responses, rate limits that are
  higher than you would like.
- Denial of service through traffic volume.
- Reports produced only by automated scanners, without a verified impact.
