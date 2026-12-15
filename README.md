# CI/CD Compromise Posture Checker, Rust port

A local, offline posture checker for a GitHub organisation and the
CI configuration around the organisation. One self contained Rust
binary, no dependencies, no network access. Nothing supplied to the
checker leaves the machine.

This build is a faithful port of the OVIA Python checker
`cicd_posture_check`. Check logic, finding wording, severities,
verdicts and exit codes match the original on the same inputs,
proven by a comparison harness that runs both builds side by side
(see Tests below). The port changes the runtime, never the checks.

**The inventory is operator-exported and operator-supplied.** An
operator exports or assembles a JSON inventory of the operator's
own organisation, covering members, tokens, repositories, workflow
defaults, environments and secrets, and hands the file to the
checker. The checker verifies nothing live: no GitHub API calls,
no live probing, no credential use. Every verdict describes the
supplied inventory, exactly as supplied, and nothing beyond the
supplied inventory.

## The case the checker encodes

Case summary, per 1Password's own disclosure of the November 2026
incident (investigation began Nov 19, 2026; re-check the
disclosure itself for updates, corrections and any later
findings): one employee's corporate GitHub account was
compromised. That single account reached source code, let
malicious code be pushed toward backend services, opened CI/CD
access, and downloaded a subset of customer administrative
metadata. Vault contents were never accessible, by design, the
product held. The pipeline around the product did not.

The lesson the checker encodes: a compromise stops being a
one-account event when one account holds standing access, push
rights to production paths, broad tokens and CI secrets within
reach. Every check below maps to a step of that path.

## Usage

```bash
cargo build --release
./target/release/cicd-posture-check --inventory path/to/inventory.json
./target/release/cicd-posture-check path/to/inventory.json
./target/release/cicd-posture-check --inventory path/to/inventory.json --json
```

Worked examples ship in `samples/`:

```bash
./target/release/cicd-posture-check --inventory samples/weak-posture-org.json
./target/release/cicd-posture-check --inventory samples/hardened-org.json
```

Exit codes: `1` when any critical finding exists, `0` otherwise,
`2` on a usage or input error. With `--json`, the report prints as
parseable JSON with per-check results, finding counts, the score
and the verdict.

Sample output, weak-posture sample (trimmed):

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

## Inventory schema

Top level is one JSON object. A field missing from the inventory
is treated as **unknown** and flagged honestly, never passed
silently, because an export gap is not evidence of a control.

```json
{
  "organisation": {
    "sso_enforced": true,
    "two_factor_required": true,
    "member_count": 38
  },
  "members": [
    {"login": "a.founder", "role": "owner",
     "two_factor_enabled": true, "last_active_days": 2,
     "outside_collaborator": false}
  ],
  "tokens": [
    {"type": "fine-grained PAT", "scopes": ["contents:read"],
     "age_days": 40, "expires": true, "owner": "c.dev"}
  ],
  "repos": [
    {"name": "backend-api", "visibility": "private",
     "production": true,
     "branch_protection": {
       "protected": true, "required_reviews": true,
       "required_review_count": 2, "codeowners_enforced": true,
       "signed_commits_required": true},
     "default_workflow_permissions": "read",
     "actions_policy": "selected",
     "third_party_actions": [
       {"uses": "actions/checkout", "pinned_to": "sha"}],
     "self_hosted_runners": false, "public_repo": false,
     "environments": [
       {"name": "production", "required_reviewers": true,
        "secrets_count": 6}],
     "secrets": [{"name": "DEPLOY_TOKEN", "last_rotated_days": 60}]}
  ]
}
```

Field notes:

- `members[].role` takes `owner`, `admin` or `member`.
- `tokens[].type` takes `classic PAT`, `fine-grained PAT`,
  `deploy key` or `app token`. An optional `tokens[].repo` names
  the repo a deploy key belongs to.
- `repos[].production` is an optional marker for a release or
  production repo. When the marker is absent, a repo carrying an
  environment named `production` counts as a production repo.
- `repos[].actions_policy` takes `all`, `selected` or `local only`.
- `third_party_actions[].pinned_to` takes `sha`, `tag` or `branch`.
- `public_repo` may be omitted when `visibility` states `public`
  or `private`; the checker reads either field.

## The eight checks, mapped to the incident path

1. **Single-account blast radius**, the compromised-account step.
   Flags owners and admins without two-factor authentication, 2FA
   not required org-wide, and SSO not enforced. Severity rises to
   critical when weaknesses combine: SSO off together with no
   org-wide 2FA requirement, or a privileged account without 2FA
   under an org that does not require 2FA.
2. **Stale access**, standing access nobody watches. Members and
   outside collaborators inactive beyond 90 days flag high;
   owners and admins inactive beyond 90 days flag critical.
3. **Over-broad tokens**, the keys a compromised account leaves
   behind. Classic PATs carrying `repo` or `admin` scopes flag
   high; tokens with no expiry flag high; deploy keys with write
   access flag high; tokens older than 180 days flag medium.
4. **Unprotected release paths**, the push step. Unprotected
   default branch, zero required reviews, CODEOWNERS not
   enforced, and unsigned commits allowed each flag high;
   unprotected branch combined with zero required reviews flags
   critical.
5. **CI permission defaults**, the opened CI/CD door. Default
   workflow token permissions set to `write` flag high; an
   actions policy of `all` flags medium.
6. **Unpinned third-party actions**, third-party code inside the
   pipeline. Actions pinned to a tag or a branch rather than a
   full commit SHA flag medium, and high on production repos.
7. **Self-hosted runners on public repos**: fork pull-request
   code executing on the operator's own machines flags critical.
8. **Environment gates and secret rotation**, CI secrets within
   reach. A production environment holding secrets with no
   required reviewers flags high; a secret unrotated beyond 365
   days flags medium.

## Verdicts and score

The report scores checks passed out of eight, lists every finding
with the inventory evidence behind the finding, and closes with
one of two verdicts:

- **POSTURE HOLDS ON SUPPLIED INVENTORY**: no critical and no
  high findings. Medium and unknown findings still print and
  still count against the score.
- **FINDINGS TO CLOSE**: at least one critical or high finding,
  listed in full.

The caveat prints with every report: the verdict covers only the
supplied inventory, and a compromised account's active session is
not visible to a posture scan.

## Documented limits

- **Supplied data only.** The checker reads one JSON file. Wrong
  or stale export data produces a wrong or stale verdict, and
  anything the export left out stays unexamined.
- **Posture, not detection.** The checker cannot see an active
  session, a live token in use, a push that already happened, or
  any runtime behaviour. A holding verdict is not evidence that
  no compromise is under way.
- **GitHub shape.** The schema models GitHub organisations and
  GitHub Actions. Other forges and CI systems need an inventory
  translated into the schema, and translation choices belong to
  the operator.
- **Thresholds are stated, not hidden.** 90 days for stale access,
  180 days for token age, 365 days for secret rotation. Operators
  who run tighter thresholds should read medium findings as
  prompts, not as passes.
- **Production marking.** Checks that weigh production repos rely
  on the `production` marker or a `production` environment name
  in the inventory. An unmarked production repo scores as a
  regular repo on the checks where severity depends on the mark.
- **Pattern judgement, not proof.** A flag states that the
  supplied inventory matches a step of the disclosed compromise
  path. Closing a finding still takes a human decision on the
  live system, followed by a fresh export and a re-run.

## Remediation order

Close critical findings first: privileged accounts without 2FA
under a weak org policy, stale owners, unprotected branches with
zero required reviews, and self-hosted runners on public repos.
Then the high findings: broad and non-expiring tokens, write
defaults in CI, production environments without reviewers. Pin
every third-party action to a full commit SHA, rotate secrets
past the year mark, and remove access from accounts inactive
beyond 90 days, or record a named exception with a review date.

## Tests

Rust tests cover the core checks, the missing-field honesty rule,
score math, both samples and CLI exit codes:

```bash
cargo test
```

The comparison harness runs the Rust binary and the Python
original side by side on the full case set the original unit
suite builds, in JSON mode and in text mode, and compares exit
codes and outputs:

```bash
python3 compare_with_original.py
```

## Sources

- 1Password's own public disclosure of the November 2026
  incident (investigation began Nov 19, 2026). The case summary
  above follows the disclosure; re-check the disclosure for
  updates before relying on any detail.

Got questions?

Licensing: developed by OVIA; OVIA retains all licensing rights. Commercial coverage is licensed directly by OVIA on licence-fee or monthly terms. The tool itself is not sold.

Created by Ovia Inc.
