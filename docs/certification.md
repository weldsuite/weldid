# OpenID certification

What it would take to certify WeldID with the OpenID Foundation, given that it
already passes the conformance suite ([conformance.md](conformance.md)). The
plan leaves it open (open question 4: "is OpenID certification worth its
fee?"). This document gives the facts for that decision; the decision and the
payment are the maintainer's.

Facts about the programme come from the OpenID Foundation's pages as read on
2026-11-18 (sources at the end). The Foundation can change them at any time;
read the fee page again before paying.

## What certification is

Self-certification: the implementer runs the Foundation's conformance suite,
publishes the results, and a responsible person signs a Declaration of
Conformance. The Foundation reviews the submission and lists the deployment on
<https://openid.net/certification/>. Nobody outside runs the tests for us: the
listing says the named version passed the named profiles, and that we vouch
for it.

What it buys: the listing and the right to say "OpenID Certified" for those
profiles. Customers' identity teams look for it when they connect their own
applications to an install. What it doesn't buy: any security review. That is
the pentest's job ([pentest-scope.md](pentest-scope.md)).

## Which profiles WeldID can certify now

| Profile | Conformance plan | WeldID | Certifiable |
|---|---|---|---|
| Basic OP | `oidcc-basic-certification-test-plan` | Passes (36 modules; only documented warnings and skips) | **Yes** |
| Config OP | `oidcc-config-certification-test-plan` | Passes | **Yes** |
| RP-Initiated Logout OP | `oidcc-rp-initiated-logout-certification-test-plan` | Passes (12 modules) | **Not alone**: a logout certification must include RP-Initiated Logout **and** one of Session Management, Front-Channel or Back-Channel Logout. WeldID has none of those three (back-channel logout is "later" in the plan) |
| Dynamic OP | `oidcc-dynamic-certification-test-plan` | Not run. WeldID's RFC 7591 registration takes public clients with the code and refresh grants only; the profile registers confidential clients and tests features WeldID leaves out (rules.md, rule 17) | No, not without building them |
| Implicit OP, Hybrid OP | | Not supported (rule 17: no implicit grant) | No |
| Form Post OP | | Not supported (`response_modes_supported` is `query`) | No |
| 3rd Party-Initiated Login OP | | Not built | No |
| Session Management, Front-Channel, Back-Channel Logout OP | | Not built | No |

So **a certification now covers Basic OP and Config OP**. Adding the logout
profile later needs back-channel logout (the plan's choice among the three)
built first; within the same calendar year that costs nothing extra (see
"Fee").

A profile is certifiable with results PASSED, REVIEW, WARNING or SKIPPED, but
never FAILED or INTERRUPTED. Our runs have the warnings and skips that
conformance.md documents. A **REVIEW** result needs evidence the suite asks
for, for example a screenshot of the error page WeldID shows for an
unregistered redirect URI, uploaded in the suite before publishing.

## The paperwork, step by step

1. **Run the plans for the release being certified**: Basic OP and Config OP,
   against an install of that exact version, with the configuration in
   `tests/conformance/` (the static clients). The certified "deployment" is
   named with its version (for example "WeldID 1.0.0"), so run them on the
   1.0 release, not on `main`. A local run takes about five minutes
   (conformance.md).
2. **Fill in REVIEW items** in the suite (screenshots), then use **"Publish
   for certification"** on each plan. The suite produces a zip of the logs
   per profile.
3. **Get a payment code** at <https://openid.net/foundation/members/certifications/new>:
   entity name ("WeldSuite …", the legal entity), the implementer's email (the
   code goes there), the deployment name and version, type "IDPs" (an OP).
   Pay by PayPal, or ask for an invoice (up to two working days). If WeldSuite
   is a member, log in first so the member fee applies.
4. **Submit** at <https://submissions.openid.net/>: the payment code; the name
   and email of the person who signs the Declaration of Conformance; an
   authorised contact (name, title, phone, email, postal address, country);
   the zip files.
5. **Sign**: the signer gets a DocuSign request, "Declaration of Conformance
   signing". The Foundation doesn't process the submission until it is
   signed. The signer should be someone who can commit the company (a
   director); the Foundation's page only says "the responsible person".
6. **Wait for review.** The Foundation mails the confirmation address when it
   approves the submission or has questions, then lists the deployment. The
   pages give no time; expect days to a few weeks.

Prepare in advance: who signs, the legal entity name, the contact details,
and (if membership is chosen) the membership itself, which takes its own
application.

## Fee

From the fee page:

| | Per new deployment |
|---|---|
| OpenID Foundation member | **USD 700** |
| Non-member | **USD 3,500** |

One payment covers **as many OP profiles as we certify for that deployment in
the same calendar year** (the page's example: Basic and Config OP, then
Implicit, Hybrid and Dynamic OP later the same year at no extra cost). An RP
certification would be a separate payment; WeldID is only an OP.

Membership (benefits page): an organisation of 1 to 25 employees pays
USD 1,000 (26 to 100: USD 5,000; over 100: USD 20,000). The page doesn't say
the period; membership is normally yearly. So:

- **Non-member**: USD 3,500 per certified version.
- **Member**: USD 1,000 membership plus USD 700, so USD 1,700 the first time,
  and USD 700 per later version while the membership runs (plus its renewal).
  Membership pays for itself from the first certification if WeldSuite has
  25 employees or fewer.

**Open-source waiver**: the Foundation waives the fee once a year for an
open-source project whose primary maintainers are **not paid** for their work
on it (and the requester must be a member). WeldID is open source from 1.0,
but its maintainers are WeldSuite's employees, so it doesn't qualify, and the
policy asks projects that can pay not to ask.

**Re-certification**: the pages don't name a re-certification fee. The
listing names a version; a new major version that we want listed is a new
deployment and a new fee, unless it falls in the same calendar year as an
earlier payment for "this deployment" (ask the Foundation how it counts a new
version of the same product before paying twice).

## Recommendation for the decision

- Certify **at 1.0, not before**: the listing names a version, and 1.0 is the
  first one customers run. Basic OP and Config OP.
- If WeldSuite has 25 employees or fewer, join first: USD 1,700 instead of
  USD 3,500, and later versions cost USD 700.
- Add **RP-Initiated + Back-Channel Logout** in the same calendar year if
  back-channel logout is built by then (no extra fee); otherwise in the next
  certification.
- Keep running the suite in CI either way (it already does, nightly and on
  protocol changes), so the certified profiles stay green between releases.

What stays with the maintainer: whether to certify at all, membership, the
payment, and who signs the Declaration.

## Sources

- Fee schedule: <https://openid.net/certification/fees/>
- How to submit: <https://openid.net/certification/how-to-submit-your-certification-request/>
- Instructions: <https://openid.net/certification/how-to-certify-your-implementation/>
- OP profiles: <https://openid.net/certification/connect_op_testing/>
- Logout profiles: <https://openid.net/certification/connect_op_logout_testing/>
- Open-source waiver: <https://openid.net/certification/open-source-project-certification-policy/>
- Membership: <https://openid.net/foundation/benefits-members/>
