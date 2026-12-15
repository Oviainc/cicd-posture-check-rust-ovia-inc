#!/usr/bin/env python3
"""Verdict comparison harness: Rust port against the Python original.

Builds the same inventory cases the original unit test suite builds,
runs both checkers on every case in JSON mode and in text mode, and
compares exit codes and outputs. JSON output is compared parsed and
deep; text output is compared byte for byte. CLI error paths compare
exit codes only, because the two argument parsers word their errors
in their own runtimes' voices.

Run with: python3 compare_with_original.py
Exit code 0 means every comparison matched.
"""

import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ORIGINAL = os.path.join(
    HERE, "..", "..", "cybersecurity-cve-system", "checkers",
    "cicd-posture-check", "cicd_posture_check.py")
RUST_BIN = os.path.join(HERE, "target", "release", "cicd-posture-check")
SAMPLES = os.path.join(HERE, "samples")


def base_inventory():
    return {
        "organisation": {
            "sso_enforced": True,
            "two_factor_required": True,
            "member_count": 3,
        },
        "members": [
            {"login": "owner1", "role": "owner", "two_factor_enabled": True,
             "last_active_days": 1, "outside_collaborator": False},
            {"login": "dev1", "role": "member", "two_factor_enabled": True,
             "last_active_days": 4, "outside_collaborator": False},
        ],
        "tokens": [
            {"type": "fine-grained PAT", "scopes": ["contents:read"],
             "age_days": 20, "expires": True, "owner": "dev1"},
        ],
        "repos": [
            {"name": "app", "visibility": "private", "production": True,
             "branch_protection": {
                 "protected": True, "required_reviews": True,
                 "required_review_count": 2, "codeowners_enforced": True,
                 "signed_commits_required": True},
             "default_workflow_permissions": "read",
             "actions_policy": "selected",
             "third_party_actions": [
                 {"uses": "actions/checkout", "pinned_to": "sha"}],
             "self_hosted_runners": False, "public_repo": False,
             "environments": [
                 {"name": "production", "required_reviewers": True,
                  "secrets_count": 3}],
             "secrets": [
                 {"name": "KEY", "last_rotated_days": 30}]},
        ],
    }


def mutated(fn):
    inv = base_inventory()
    fn(inv)
    return inv


CASES = [
    ("base clean inventory", base_inventory()),
    ("owner without 2fa", mutated(
        lambda i: i["members"][0].update(two_factor_enabled=False))),
    ("combined org weakness", mutated(lambda i: i["organisation"].update(
        sso_enforced=False, two_factor_required=False))),
    ("owner without 2fa and no org requirement", mutated(
        lambda i: (i["organisation"].update(two_factor_required=False),
                   i["members"][0].update(two_factor_enabled=False)))),
    ("sso off alone", mutated(
        lambda i: i["organisation"].update(sso_enforced=False))),
    ("member without 2fa", mutated(
        lambda i: i["members"][1].update(two_factor_enabled=False))),
    ("missing organisation", mutated(lambda i: i.pop("organisation"))),
    ("stale owner", mutated(
        lambda i: i["members"][0].update(last_active_days=200))),
    ("stale member 91 days", mutated(
        lambda i: i["members"][1].update(last_active_days=91))),
    ("stale outside collaborator", mutated(
        lambda i: i["members"][1].update(
            last_active_days=300, outside_collaborator=True))),
    ("member at exactly 90 days", mutated(
        lambda i: i["members"][1].update(last_active_days=90))),
    ("missing last_active_days", mutated(
        lambda i: i["members"][0].pop("last_active_days"))),
    ("classic PAT repo scope", mutated(lambda i: i.update(tokens=[
        {"type": "classic PAT", "scopes": ["repo"], "age_days": 10,
         "expires": True, "owner": "dev1"}]))),
    ("classic PAT admin scope", mutated(lambda i: i.update(tokens=[
        {"type": "classic PAT", "scopes": ["admin:org"], "age_days": 10,
         "expires": True, "owner": "dev1"}]))),
    ("old token 181 days", mutated(
        lambda i: i["tokens"][0].update(age_days=181))),
    ("token without expiry", mutated(
        lambda i: i["tokens"][0].update(expires=False))),
    ("write deploy key", mutated(lambda i: i.update(tokens=[
        {"type": "deploy key", "scopes": ["write"], "age_days": 5,
         "expires": True, "owner": "ci", "repo": "app"}]))),
    ("read deploy key", mutated(lambda i: i.update(tokens=[
        {"type": "deploy key", "scopes": ["read"], "age_days": 5,
         "expires": True, "owner": "ci", "repo": "app"}]))),
    ("missing token expires", mutated(
        lambda i: i["tokens"][0].pop("expires"))),
    ("unprotected branch", mutated(
        lambda i: i["repos"][0]["branch_protection"].update(
            protected=False))),
    ("unprotected plus zero reviews", mutated(
        lambda i: i["repos"][0]["branch_protection"].update(
            protected=False, required_reviews=False,
            required_review_count=0))),
    ("zero review count only", mutated(
        lambda i: i["repos"][0]["branch_protection"].update(
            required_review_count=0))),
    ("codeowners not enforced", mutated(
        lambda i: i["repos"][0]["branch_protection"].update(
            codeowners_enforced=False))),
    ("unsigned commits allowed", mutated(
        lambda i: i["repos"][0]["branch_protection"].update(
            signed_commits_required=False))),
    ("missing branch protection", mutated(
        lambda i: i["repos"][0].pop("branch_protection"))),
    ("write default workflow permissions", mutated(
        lambda i: i["repos"][0].update(
            default_workflow_permissions="write"))),
    ("actions policy all", mutated(
        lambda i: i["repos"][0].update(actions_policy="all"))),
    ("actions policy local only", mutated(
        lambda i: i["repos"][0].update(actions_policy="local only"))),
    ("missing default workflow permissions", mutated(
        lambda i: i["repos"][0].pop("default_workflow_permissions"))),
    ("tag pin on production repo", mutated(
        lambda i: i["repos"][0].update(third_party_actions=[
            {"uses": "actions/checkout", "pinned_to": "tag"}]))),
    ("branch pin on non production repo", mutated(
        lambda i: (i["repos"][0].update(production=False, environments=[]),
                   i["repos"][0].update(third_party_actions=[
                       {"uses": "actions/setup-node",
                        "pinned_to": "branch"}])))),
    ("missing pinned_to", mutated(
        lambda i: i["repos"][0].update(third_party_actions=[
            {"uses": "a/b"}]))),
    ("self hosted runners on public repo", mutated(
        lambda i: i["repos"][0].update(
            self_hosted_runners=True, public_repo=True))),
    ("public via visibility field", mutated(
        lambda i: (i["repos"][0].update(self_hosted_runners=True),
                   i["repos"][0].pop("public_repo"),
                   i["repos"][0].update(visibility="public")))),
    ("self hosted runners on private repo", mutated(
        lambda i: i["repos"][0].update(self_hosted_runners=True))),
    ("missing runner field", mutated(
        lambda i: i["repos"][0].pop("self_hosted_runners"))),
    ("production env without reviewers holding secrets", mutated(
        lambda i: i["repos"][0]["environments"][0].update(
            required_reviewers=False))),
    ("production env without reviewers and no secrets", mutated(
        lambda i: i["repos"][0]["environments"][0].update(
            required_reviewers=False, secrets_count=0))),
    ("non production env without reviewers", mutated(
        lambda i: i["repos"][0]["environments"][0].update(
            name="staging", required_reviewers=False))),
    ("secret unrotated 366 days", mutated(
        lambda i: i["repos"][0]["secrets"][0].update(
            last_rotated_days=366))),
    ("secret rotated at 365 days", mutated(
        lambda i: i["repos"][0]["secrets"][0].update(
            last_rotated_days=365))),
    ("missing secret rotation", mutated(
        lambda i: i["repos"][0]["secrets"][0].pop("last_rotated_days"))),
    ("empty inventory", {}),
    ("mixed score math case", mutated(
        lambda i: i["repos"][0].update(
            default_workflow_permissions="write"))),
    ("medium only findings", mutated(
        lambda i: i["tokens"][0].update(age_days=400))),
]


def run(cmd, args):
    proc = subprocess.run(cmd + args, capture_output=True, text=True)
    return proc.returncode, proc.stdout


def compare_case(name, inv, tmpdir):
    path = os.path.join(tmpdir, "inv.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(inv, handle)
    results = []
    for mode in (["--json"], []):
        py_code, py_out = run(
            ["python3", ORIGINAL], ["--inventory", path] + mode)
        rs_code, rs_out = run([RUST_BIN], ["--inventory", path] + mode)
        ok = py_code == rs_code
        if mode:
            try:
                ok = ok and json.loads(py_out) == json.loads(rs_out)
            except json.JSONDecodeError:
                ok = False
        else:
            ok = ok and py_out == rs_out
        results.append(ok)
    return results


def main():
    if not os.path.exists(RUST_BIN):
        print("Rust binary not built: run cargo build --release first.")
        return 1
    total = 0
    failed = []

    def record(name, ok):
        nonlocal total
        total += 1
        if not ok:
            failed.append(name)

    with tempfile.TemporaryDirectory() as tmpdir:
        for name, inv in CASES:
            for mode_name, ok in zip(
                    ("json", "text"),
                    compare_case(name, copy.deepcopy(inv), tmpdir)):
                record("%s (%s mode)" % (name, mode_name), ok)
        # Shipped samples, both modes, byte and verdict comparison.
        for sample in ("hardened-org.json", "weak-posture-org.json"):
            path = os.path.join(SAMPLES, sample)
            for mode in (["--json"], []):
                py_code, py_out = run(
                    ["python3", ORIGINAL], ["--inventory", path] + mode)
                rs_code, rs_out = run(
                    [RUST_BIN], ["--inventory", path] + mode)
                ok = py_code == rs_code
                if mode:
                    ok = ok and json.loads(py_out) == json.loads(rs_out)
                else:
                    ok = ok and py_out == rs_out
                record("sample %s (%s mode)"
                       % (sample, "json" if mode else "text"), ok)
        # CLI paths: exit codes, plus stdout where the mode defines it.
        cli_cases = [
            ("no arguments", [], None),
            ("missing file", ["--inventory",
                               os.path.join(tmpdir, "nope.json")], None),
            ("positional hardened sample",
             [os.path.join(SAMPLES, "hardened-org.json")], "stdout"),
        ]
        bad = os.path.join(tmpdir, "bad.json")
        with open(bad, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        cli_cases.append(("malformed json", ["--inventory", bad], None))
        nonobj = os.path.join(tmpdir, "list.json")
        with open(nonobj, "w", encoding="utf-8") as handle:
            handle.write("[1, 2, 3]")
        cli_cases.append(
            ("non object json", ["--inventory", nonobj], None))
        for name, args, compare_stdout in cli_cases:
            py_code, py_out = run(["python3", ORIGINAL], args)
            rs_code, rs_out = run([RUST_BIN], args)
            ok = py_code == rs_code
            if compare_stdout == "stdout":
                ok = ok and py_out == rs_out
            record("cli: %s" % name, ok)

    print("Comparisons run: %d" % total)
    print("Mismatches: %d" % len(failed))
    for name in failed:
        print("  MISMATCH: %s" % name)
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
